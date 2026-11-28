<?php

declare(strict_types=1);

namespace BlessingYggdrasil;

use App\Models\Player;
use App\Models\User;
use App\Services\Auth\AccountSecurity;
use App\Services\Textures\TextureBlobs;
use App\Services\Textures\TextureImages;
use App\Services\Textures\TextureReferences;
use App\Services\Textures\TextureWorkBudget;
use Illuminate\Support\Facades\DB;
use OpenSSLAsymmetricKey;

final class Profiles
{
    private const MAP = 'ygg_v1_profiles';
    private const MAX_PER_ACCOUNT = 128;
    private ?OpenSSLAsymmetricKey $key = null;
    private ?string $publicKey = null;

    public function __construct(private TextureReferences $textures, private string $keyPath) {}

    public static function validName(string $name): bool
    {
        return preg_match('/\A[A-Za-z0-9_]{1,16}\z/', $name) === 1;
    }

    public static function validUuid(string $id): bool
    {
        return preg_match('/\A[0-9a-fA-F]{32}\z/', $id) === 1;
    }

    public function eligible(User $user): bool
    {
        // Administrators and super-admins may use external login too; allowsOAuth() still rejects banned/blocked accounts.
        return app(AccountSecurity::class)->allowsOAuth($user);
    }

    public function assertConfigured(): void
    {
        $this->origin();
        $this->signingKey();
    }

    public function metadata(): array
    {
        $this->assertConfigured();

        return [
            'meta' => [
                'serverName' => (string) option('site_name', 'Blessing Skin'),
                'implementationName' => 'Blessing Yggdrasil',
                'implementationVersion' => '1.0.0',
            ],
            'skinDomains' => [parse_url($this->origin(), PHP_URL_HOST)],
            'signaturePublickey' => $this->publicKey,
        ];
    }

    /** @return array<int, array{id: string, name: string}> Identities indexed by internal player ID. */
    public function available(User $user): array
    {
        $db = DB::connection();
        $rows = $db->table('players as p')->join(self::MAP.' as m', 'm.player_id', '=', 'p.pid')
            ->where('p.uid', $user->uid)->orderBy('p.pid')->limit(self::MAX_PER_ACCOUNT + 1)
            ->get(['p.pid', 'p.name', 'm.uuid']);
        if ($rows->count() > self::MAX_PER_ACCOUNT) {
            throw ProtocolFault::profileLimit();
        }
        $profiles = [];
        foreach ($rows as $row) {
            if (self::validName($row->name) && $this->uniquePid($row->name) === (int) $row->pid) {
                $profiles[(int) $row->pid] = ['id' => $row->uuid, 'name' => $row->name];
            }
        }

        return $profiles;
    }

    /** @return array{player: Player, identity: array{id: string, name: string}}|null */
    public function byPid(int $pid): ?array
    {
        $uuid = DB::table(self::MAP)->where('player_id', $pid)->value('uuid');
        $player = is_string($uuid) ? Player::with('user:uid,email,verified,permission,account_version')->find($pid) : null;
        if (!$player || !$player->user || !$this->eligible($player->user)
            || !self::validName($player->name) || $this->uniquePid($player->name) !== $pid) {
            return null;
        }

        return ['player' => $player, 'identity' => ['id' => $uuid, 'name' => $player->name]];
    }

    public function byName(string $name): ?array
    {
        $pid = self::validName($name) ? $this->uniquePid($name) : null;
        $profile = $pid !== null ? $this->byPid($pid) : null;
        // A concurrent rename must not cause a differently named result for the search.
        return $profile && strcasecmp($profile['identity']['name'], $name) === 0 ? $profile : null;
    }

    public function byUuid(string $uuid): ?array
    {
        $pid = self::validUuid($uuid) ? DB::table(self::MAP)->where('uuid', strtolower($uuid))->value('player_id') : null;

        return $pid !== null ? $this->byPid((int) $pid) : null;
    }

    public function userIdentity(User $user): array
    {
        $id = substr(hash_hmac('sha256', 'blessing:yggdrasil:user:v1:'.$user->uid, (string) config('app.key')), 0, 32);
        $id[12] = '8';
        $id[16] = dechex(8 | (hexdec($id[16]) & 3));

        return ['id' => $id, 'properties' => []];
    }

    public function full(array $profile, bool $signed): array
    {
        $player = $profile['player'];
        $identity = $profile['identity'];
        $entries = [];
        foreach (['skin' => 'SKIN', 'cape' => 'CAPE'] as $slot => $javaType) {
            $visible = $this->textures->gameTexture($player->user, $player->{$slot}, $slot);
            $png = $visible ? $this->publicPng($visible->hash, [$visible->type]) : null;
            if ($png !== null) {
                $entries[$javaType] = ['url' => $this->origin().'/api/yggdrasil/textures/'.$visible->hash.'/'.hash('sha256', $png)];
                if ($slot === 'skin' && $visible->model === 'slim') {
                    $entries[$javaType]['metadata'] = ['model' => 'slim'];
                }
            }
        }
        $property = ['name' => 'textures', 'value' => base64_encode(json_encode([
            'timestamp' => now()->getTimestampMs(),
            'profileId' => $identity['id'],
            'profileName' => $identity['name'],
            'textures' => (object) $entries,
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR))];
        if ($signed) {
            // Legacy Java texture-property wire format only; never this algorithm for TLS or OAuth.
            if (!@openssl_sign($property['value'], $signature, $this->signingKey(), OPENSSL_ALGO_SHA1)) {
                throw ProtocolFault::unavailable();
            }
            $property['signature'] = base64_encode($signature);
        }

        return $identity + ['properties' => [$property]];
    }

    public function download(string $sourceHash, string $pngHash): ?string
    {
        if (!TextureBlobs::validHash($sourceHash) || !TextureBlobs::validHash($pngHash)) {
            return null;
        }
        $bytes = $this->publicPng($sourceHash, ['steve', 'alex', 'cape']);

        return $bytes !== null && hash_equals($pngHash, hash('sha256', $bytes)) ? $bytes : null;
    }

    private function publicPng(string $sourceHash, array $types): ?string
    {
        // _Every_ retrieval checks a live public row before any GD work; it never uses a private URL.
        $publishedTypes = \App\Models\Texture::query()->published()->where('hash', $sourceHash)
            ->whereIn('type', $types)->distinct()->pluck('type')->all();
        if ($publishedTypes === []) {
            return null;
        }

        return app(TextureWorkBudget::class)->run(static function () use ($sourceHash, $publishedTypes): ?string {
            [, $source] = app(TextureBlobs::class)->probe($sourceHash);
            if ($source === null) {
                return null;
            }
            $images = app(TextureImages::class);
            foreach ($publishedTypes as $type) {
                if ($images->matches($source, $type)) {
                    // Re-encode only validated pixels: never forward the source PNG or arbitrary chunks to Java.
                    return $images->encode($images->decode($source), 'png');
                }
            }

            return null;
        });
    }

    private function uniquePid(string $name): ?int
    {
        $ids = DB::table('players')->whereRaw('lower(name) = ?', [strtolower($name)])->limit(2)->pluck('pid');

        return $ids->count() === 1 ? (int) $ids[0] : null;
    }

    private function origin(): string
    {
        $parts = parse_url((string) config('app.url'));
        $host = $parts['host'] ?? null;
        if (($parts['scheme'] ?? null) !== 'https' || !is_string($host)
            || !preg_match('/\A[A-Za-z0-9][A-Za-z0-9.-]{0,251}[A-Za-z0-9]\z/', $host)
            || isset($parts['user'], $parts['pass']) || isset($parts['user']) || isset($parts['pass'])
            || isset($parts['query']) || isset($parts['fragment']) || !in_array($parts['path'] ?? '', ['', '/'], true)
            || (isset($parts['port']) && ($parts['port'] < 1 || $parts['port'] > 65535))) {
            throw ProtocolFault::unavailable();
        }

        return 'https://'.strtolower($host).(isset($parts['port']) ? ':'.$parts['port'] : '');
    }

    private function signingKey(): OpenSSLAsymmetricKey
    {
        if ($this->key !== null) {
            return $this->key;
        }
        $path = $this->keyPath;
        $test = app()->environment('testing');
        $canonical = realpath($path);
        if ($canonical === false || is_link($path) || (!$test && ($canonical !== $path || PHP_OS_FAMILY === 'Windows'))) {
            throw ProtocolFault::unavailable();
        }
        if (!$test) {
            for ($parent = dirname($path); ; $parent = dirname($parent)) {
                $stat = @lstat($parent);
                if ($stat === false || ($stat['mode'] & 0170022) !== 0040000 || $stat['uid'] !== 0 || is_writable($parent)) {
                    throw ProtocolFault::unavailable();
                }
                if (dirname($parent) === $parent) {
                    break;
                }
            }
        }
        $file = is_file($path) ? @fopen($path, 'rb') : false;
        if ($file === false) {
            throw ProtocolFault::unavailable();
        }
        try {
            $stat = fstat($file);
            if ($stat === false || ($stat['mode'] & 0170000) !== 0100000 || $stat['nlink'] !== 1
                || (!$test && ($stat['uid'] !== 0 || ($stat['mode'] & 07777) !== 0440 || is_writable($path)))
                || $stat['size'] < 1 || $stat['size'] > 16384) {
                throw ProtocolFault::unavailable();
            }
            $pem = stream_get_contents($file, 16385);
            $private = is_string($pem) && strlen($pem) === $stat['size'] ? @openssl_pkey_get_private($pem) : false;
            unset($pem);
        } finally {
            fclose($file);
        }
        $details = $private ? openssl_pkey_get_details($private) : false;
        if (!$details || $details['type'] !== OPENSSL_KEYTYPE_RSA || $details['bits'] < 2048 || $details['bits'] > 4096) {
            throw ProtocolFault::unavailable();
        }
        $this->publicKey = $details['key'];

        return $this->key = $private;
    }
}
