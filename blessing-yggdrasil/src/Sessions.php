<?php

namespace BlessingYggdrasil;

use App\Models\User;
use App\Services\Auth\AccountSecurity;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use InvalidArgumentException;
use LogicException;
use SensitiveParameter;

/** The Yggdrasil store shares the default SQLite connection with AccountSecurity. */
final class Sessions
{
    private const SCHEMA = 'ygg_v1_schema';
    private const TOKENS = 'ygg_v1_tokens';
    private const JOINS = 'ygg_v1_joins';
    private const TOKEN_TTL = 15 * 24 * 60 * 60;
    private const JOIN_TTL = 30;
    private const TOKEN_LIMIT = 10;
    private const JOIN_LIMIT = 16;
    private const PRUNE_LIMIT = 64;
    private const ACCOUNT_COLUMNS = ['uid', 'email', 'permission', 'verified', 'account_version'];

    public function __construct(private AccountSecurity $security, private Encrypter $encrypter)
    {
    }

    public function ready(): bool
    {
        try {
            $db = DB::connection();

            return $this->hasForeignKeys($db)
                && (int) $db->table(self::SCHEMA)->useWritePdo()->where('id', 1)->value('version') === 1;
        } catch (QueryException) {
            return false;
        }
    }

    /** @return array{accessToken: string, clientToken: string} */
    public function issue(User $user, #[SensitiveParameter] ?string $clientToken, ?int $pid): array
    {
        $db = $this->writeConnection();
        $clientToken ??= $this->newClientToken();
        if (!$this->validClientToken($clientToken)) {
            throw new InvalidArgumentException('Client token must be UTF-8 and at most 256 bytes.');
        }

        $row = $db->table('users')->where('uid', $user->uid)->first(self::ACCOUNT_COLUMNS);
        if ($row === null || $user->getConnection() !== $db || $user->account_version !== (int) $row->account_version
            || !$this->allows($this->account($db, $row))) {
            throw new AuthenticationException();
        }
        $this->requireOwnedPlayer($db, (int) $row->uid, $pid);

        return $this->storeToken($db, (int) $row->uid, (int) $row->account_version, $clientToken, $pid, now()->getTimestamp());
    }

    /** @return array{id: int, user: User, pid: ?int, clientCipher: string}|null */
    public function current(#[SensitiveParameter] string $accessToken, #[SensitiveParameter] ?string $clientToken = null): ?array
    {
        if (!$this->validAccessToken($accessToken) || ($clientToken !== null && !$this->validClientToken($clientToken))) {
            return null;
        }

        $db = DB::connection();
        $row = $this->liveTokens($db, now()->getTimestamp())->where('t.access_hash', hash('sha256', $accessToken))->first();
        $current = $this->state($db, $row);
        if ($current === null || $clientToken === null) {
            return $current;
        }

        $expected = $this->decryptClientToken($current['clientCipher']);

        // Fixed-length inputs to hash_equals avoid using the token length as a check.
        return $expected !== null && hash_equals(hash('sha256', $expected, true), hash('sha256', $clientToken, true))
            ? $current : null;
    }

    /**
     * @param  array{id: int, user: User, pid: ?int, clientCipher: string}  $current
     * @return array{accessToken: string, clientToken: string}
     */
    public function rotate(#[SensitiveParameter] array $current, ?int $pid): array
    {
        $db = $this->writeConnection();
        $now = now()->getTimestamp();
        $row = $this->requireLiveToken($db, $current, $now);
        $clientToken = $this->decryptClientToken($row->client_cipher);
        if ($clientToken === null) {
            throw new AuthenticationException();
        }

        $boundPid = $row->player_id === null ? null : (int) $row->player_id;
        if ($boundPid !== null && $pid !== null && $boundPid !== $pid) {
            throw new AuthenticationException();
        }
        $pid ??= $boundPid;
        $this->requireOwnedPlayer($db, (int) $row->uid, $pid);

        return $this->storeToken($db, (int) $row->uid, (int) $row->account_version, $clientToken, $pid, $now, (int) $row->id);
    }

    public function invalidate(#[SensitiveParameter] string $accessToken): void
    {
        if ($this->validAccessToken($accessToken)) {
            $this->writeConnection()->table(self::TOKENS)->where('access_hash', hash('sha256', $accessToken))->delete();
        }
    }

    public function signout(User $user): void
    {
        $this->writeConnection()->table(self::TOKENS)->where('user_id', $user->uid)->delete();
    }

    /** @param array{id: int, user: User, pid: ?int, clientCipher: string} $current */
    public function join(#[SensitiveParameter] array $current, string $serverId, string $name, string $source): void
    {
        $db = $this->writeConnection();
        $now = now()->getTimestamp();
        $row = $this->requireLiveToken($db, $current, $now);
        $sourceDigest = $this->sourceDigest($source);
        if ($row->player_id === null || $row->player_name !== $name || $sourceDigest === null) {
            throw new AuthenticationException();
        }

        $key = $this->associationKey($serverId, $name);
        $this->pruneExpired($db, $now);
        $db->table(self::JOINS)->where('association_key', $key)->delete();
        $db->table(self::JOINS)->insert([
            'token_id' => (int) $row->id,
            'association_key' => $key,
            'source_digest' => $sourceDigest,
            'expires_at' => min($now + self::JOIN_TTL, (int) $row->expires_at),
        ]);
        $this->keepNewest($db, self::JOINS, 'token_id', (int) $row->id, self::JOIN_LIMIT);
    }

    /** @return array{id: int, user: User, pid: ?int, clientCipher: string}|null */
    public function joined(string $serverId, string $name, ?string $source): ?array
    {
        $now = now()->getTimestamp();
        $db = DB::connection();
        $row = $this->liveTokens($db, $now)
            ->join(self::JOINS.' as j', 'j.token_id', '=', 't.id')
            ->where('j.association_key', $this->associationKey($serverId, $name))
            ->where('j.expires_at', '>', $now)
            ->addSelect('j.source_digest')
            ->first();
        if ($row === null || $row->player_id === null || $row->player_name !== $name) {
            return null;
        }
        if ($source !== null) {
            $digest = $this->sourceDigest($source);
            if ($digest === null || !hash_equals($row->source_digest, $digest)) {
                return null;
            }
        }

        return $this->state($db, $row);
    }

    private function writeConnection(): Connection
    {
        $db = DB::connection();
        if ($db->transactionLevel() < 1 || !$this->hasForeignKeys($db)) {
            throw new LogicException('Yggdrasil writes require the account-security transaction on SQLite with foreign keys enabled.');
        }

        return $db;
    }

    private function hasForeignKeys(Connection $db): bool
    {
        return $db->getDriverName() === 'sqlite'
            && (int) ($db->selectOne('PRAGMA foreign_keys', [], false)->foreign_keys ?? 0) === 1;
    }

    /** One snapshot of the current token, account and owning player, even outside a caller transaction. */
    private function liveTokens(Connection $db, int $now): Builder
    {
        return $db->table(self::TOKENS.' as t')->useWritePdo()
            ->join('users as u', 'u.uid', '=', 't.user_id')
            ->leftJoin('players as p', fn ($join) => $join->on('p.pid', '=', 't.player_id')->on('p.uid', '=', 't.user_id'))
            ->where('t.expires_at', '>', $now)
            ->whereColumn('t.account_version', 'u.account_version')
            ->where('u.permission', '<>', User::BANNED)
            ->where(fn ($query) => $query->whereNull('t.player_id')->orWhereNotNull('p.pid'))
            ->select(['t.id', 't.player_id', 't.client_cipher', 't.expires_at', 'p.name as player_name',
                ...array_map(fn (string $column) => 'u.'.$column, self::ACCOUNT_COLUMNS)]);
    }

    private function account(Connection $db, #[SensitiveParameter] object $row): User
    {
        // Never select/return the password, remember token, or verification token.
        return (new User())->newFromBuilder(array_intersect_key((array) $row, array_flip(self::ACCOUNT_COLUMNS)), $db->getName());
    }

    private function allows(User $user): bool
    {
        return $this->security->allowsOAuth($user);
    }

    /** @return array{id: int, user: User, pid: ?int, clientCipher: string}|null */
    private function state(Connection $db, #[SensitiveParameter] ?object $row): ?array
    {
        if ($row === null || !$this->allows($user = $this->account($db, $row))) {
            return null;
        }

        return [
            'id' => (int) $row->id,
            'user' => $user,
            'pid' => $row->player_id === null ? null : (int) $row->player_id,
            'clientCipher' => $row->client_cipher,
        ];
    }

    private function requireLiveToken(Connection $db, #[SensitiveParameter] array $current, int $now): object
    {
        $id = $current['id'] ?? null;
        $snapshot = $current['user'] ?? null;
        if (!is_int($id) || !$snapshot instanceof User) {
            throw new AuthenticationException();
        }
        $row = $this->liveTokens($db, $now)->where('t.id', $id)->where('t.user_id', $snapshot->uid)->first();
        if ($this->state($db, $row) === null) {
            throw new AuthenticationException();
        }

        return $row;
    }

    private function requireOwnedPlayer(Connection $db, int $uid, ?int $pid): void
    {
        if ($pid !== null && !$db->table('players')->where('pid', $pid)->where('uid', $uid)->exists()) {
            throw new AuthenticationException();
        }
    }

    /** @return array{accessToken: string, clientToken: string} */
    private function storeToken(
        Connection $db,
        int $uid,
        int $version,
        #[SensitiveParameter] string $clientToken,
        ?int $pid,
        int $now,
        ?int $replaces = null,
    ): array {
        $accessToken = bin2hex(random_bytes(32));
        $cipher = $this->encrypter->encrypt($clientToken, false);
        $this->pruneExpired($db, $now);
        $db->table(self::TOKENS)->insert([
            'user_id' => $uid,
            'player_id' => $pid,
            'account_version' => $version,
            'access_hash' => hash('sha256', $accessToken),
            'client_cipher' => $cipher,
            'expires_at' => $now + self::TOKEN_TTL,
        ]);
        if ($replaces !== null) {
            $db->table(self::TOKENS)->where('id', $replaces)->delete();
        }
        $this->keepNewest($db, self::TOKENS, 'user_id', $uid, self::TOKEN_LIMIT);

        return ['accessToken' => $accessToken, 'clientToken' => $clientToken];
    }

    private function pruneExpired(Connection $db, int $now): void
    {
        foreach ([self::JOINS, self::TOKENS] as $table) {
            $batch = $db->table($table)->select('id')->where('expires_at', '<=', $now)->orderBy('expires_at')->limit(self::PRUNE_LIMIT);
            $db->table($table)->whereIn('id', $batch)->delete();
        }
    }

    private function keepNewest(Connection $db, string $table, string $ownerKey, int $ownerId, int $limit): void
    {
        $keep = $db->table($table)->select('id')->where($ownerKey, $ownerId)->orderByDesc('id')->limit($limit);
        $db->table($table)->where($ownerKey, $ownerId)->whereNotIn('id', $keep)->delete();
    }

    private function newClientToken(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);

        return bin2hex($bytes);
    }

    private function validAccessToken(#[SensitiveParameter] string $token): bool
    {
        return strlen($token) === 64 && preg_match('/\A[0-9a-f]{64}\z/', $token) === 1;
    }

    private function validClientToken(#[SensitiveParameter] string $token): bool
    {
        return strlen($token) <= 256 && preg_match('//u', $token) === 1;
    }

    private function decryptClientToken(#[SensitiveParameter] string $cipher): ?string
    {
        try {
            $value = $this->encrypter->decrypt($cipher, false);

            return is_string($value) && $this->validClientToken($value) ? $value : null;
        } catch (DecryptException) {
            return null;
        }
    }

    private function associationKey(string $serverId, string $name): string
    {
        return hash('sha256', strlen($serverId).':'.$serverId.$name);
    }

    private function sourceDigest(#[SensitiveParameter] string $source): ?string
    {
        if (filter_var($source, FILTER_VALIDATE_IP) === false || ($packed = inet_pton($source)) === false) {
            return null;
        }
        if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\0", 10)."\xff\xff") {
            $packed = substr($packed, 12); // IPv4-mapped IPv6 and the equivalent IPv4 source match.
        }

        return hash_hmac('sha256', "blessing-yggdrasil:join-source:v1\0".$packed, $this->encrypter->getKey());
    }
}
