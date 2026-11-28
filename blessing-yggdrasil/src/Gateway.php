<?php

declare(strict_types=1);

namespace BlessingYggdrasil;

use App\Models\User;
use App\Services\Auth\AccountIdentity;
use App\Services\Auth\AccountSecurity;
use App\Services\Auth\AccountThrottle;
use App\Services\Auth\PasswordCipher;
use Blessing\Filter;
use Blessing\Rejection;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Exceptions\HttpResponseException;
use Illuminate\Http\Request;
use SensitiveParameter;
use stdClass;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Throwable;

final class Gateway
{
    private const MAX_BODY = 16384;
    private const MAX_NAMES = 10;
    private const NO_STORE = ['Cache-Control' => 'private, no-store'];

    public function __construct(
        private Sessions $sessions,
        private Profiles $profiles,
        private AccountSecurity $security,
        private AccountThrottle $throttle,
        private PasswordCipher $cipher,
        private Filter $filter,
    ) {}

    public function handle(#[SensitiveParameter] Request $request): Response
    {
        $route = $request->route()->getName();
        if (!is_string($route) || !str_starts_with($route, Routes::NAME)) {
            return $this->fail(ProtocolFault::bad());
        }
        $action = substr($route, strlen(Routes::NAME));
        try {
            if (!$request->isSecure() || !$this->sessions->ready()) {
                throw ProtocolFault::unavailable();
            }
            $source = AccountIdentity::source($request);
            if (in_array($action, ['authenticate', 'signout'], true)) {
                $this->throttle->reserve('ygg-v1-credentials', $source, 12, 60);
            } else {
                [$group, $limit] = match ($action) {
                    'metadata' => ['metadata', 120],
                    'names', 'profile' => ['profiles', 60],
                    'texture' => ['textures', 120],
                    'join', 'hasJoined' => ['session', 180],
                    'refresh', 'validate', 'invalidate' => ['token', 120],
                    default => throw ProtocolFault::bad(),
                };
                $this->throttle->reserve('ygg-v1-'.$group, $source, $limit, 60);
            }

            return match ($action) {
                'metadata' => $this->json($this->profiles->metadata()),
                'authenticate' => $this->credentials($this->object($request), false),
                'signout' => $this->credentials($this->object($request), true),
                'refresh' => $this->refresh($this->object($request)),
                'validate' => $this->validate($this->object($request)),
                'invalidate' => $this->invalidate($this->object($request)),
                'join' => $this->join($this->object($request), $source),
                'hasJoined' => $this->hasJoined($this->query($request)),
                'profile' => $this->profile((string) $request->route('uuid'), $this->query($request)),
                'names' => $this->names($this->payload($request)),
                'texture' => $this->texture((string) $request->route('source'), (string) $request->route('digest')),
            };
        } catch (ProtocolFault $error) {
            return $this->fail($error);
        } catch (AuthenticationException) {
            return $this->fail(in_array($action, ['authenticate', 'signout'], true)
                ? ProtocolFault::credentials() : ProtocolFault::token());
        } catch (HttpResponseException $error) {
            $retry = $error->getResponse()->headers->get('Retry-After');
            if ($error->getResponse()->getStatusCode() === 429 && is_string($retry) && preg_match('/\A[1-9][0-9]{0,3}\z/', $retry)) {
                return $this->fail(ProtocolFault::limited())->header('Retry-After', $retry);
            }

            return $this->fail(ProtocolFault::unavailable());
        } catch (ServiceUnavailableHttpException) {
            return $this->fail(ProtocolFault::unavailable())->header('Retry-After', '1');
        } catch (Throwable) {
            // Do not hand secrets, SQL bindings, or a parsed request to exception reporters.
            return $this->fail(ProtocolFault::unavailable());
        }
    }

    private function credentials(#[SensitiveParameter] stdClass $input, bool $signout): Response
    {
        $email = AccountIdentity::email($this->string($input, 'username', 400));
        $secret = $this->string($input, 'password', 4096, true);
        if (mb_strlen($secret, 'UTF-8') > 1024 || str_contains($secret, "\0")) {
            throw ProtocolFault::bad();
        }
        $client = $signout ? null : $this->client($input);
        $includeUser = !$signout && $this->includeUser($input);
        if (!$signout && property_exists($input, 'agent') && (!$input->agent instanceof stdClass
            || ($input->agent->name ?? null) !== 'Minecraft' || ($input->agent->version ?? null) !== 1)) {
            throw ProtocolFault::bad();
        }
        $user = AccountIdentity::canMail($email) ? AccountIdentity::findByEmail($email) : null;
        $subject = $user ? 'user:'.$user->uid : 'unknown:'.$email;
        $this->throttle->subject('ygg-v1-credentials', $subject, 8, 900);
        // Share the per-account web password budget without sharing its interactive CAPTCHA counter.
        $this->throttle->subject('login', $subject, 20, 900);
        $this->throttle->subject('ygg-v1-password-work', 'installation', 90, 60);
        if (!$user || !$this->profiles->eligible($user)) {
            $this->cipher->dummyVerify($secret);
            throw ProtocolFault::credentials();
        }
        if (!$user->verifyPassword($secret) || $this->filter->apply('can_login', null, [$email, null]) instanceof Rejection) {
            throw ProtocolFault::credentials();
        }
        if (!$signout) {
            $this->profiles->assertConfigured();
        }
        $grant = $this->security->serialized(function () use ($user, $signout, $client, $includeUser): ?array {
            $locked = User::query()->lockForUpdate()->find($user->uid);
            if (!$locked || !$this->profiles->eligible($locked) || $locked->account_version !== $user->account_version
                || !hash_equals($locked->password, $user->password)) {
                throw ProtocolFault::credentials();
            }
            if ($signout) {
                $this->sessions->signout($locked);

                return null;
            }
            $available = $this->profiles->available($locked);
            $pid = count($available) === 1 ? array_key_first($available) : null;
            $grant = $this->sessions->issue($locked, $client, $pid) + ['availableProfiles' => array_values($available)];
            if ($pid !== null) {
                $grant['selectedProfile'] = $available[$pid];
            }
            if ($includeUser) {
                $grant['user'] = $this->profiles->userIdentity($locked);
            }

            return $grant;
        });

        return $grant === null ? $this->empty() : $this->json($grant);
    }

    private function refresh(#[SensitiveParameter] stdClass $input): Response
    {
        $access = $this->access($input);
        $client = $this->client($input);
        $includeUser = $this->includeUser($input);
        $select = property_exists($input, 'selectedProfile');
        $profileId = null;
        if ($select) {
            if (!$input->selectedProfile instanceof stdClass) {
                throw ProtocolFault::bad();
            }
            $profileId = $this->uuid($this->string($input->selectedProfile, 'id', 32));
        }
        $this->profiles->assertConfigured();
        $grant = $this->security->serialized(function () use ($access, $client, $includeUser, $profileId, $select): array {
            $current = $this->sessions->current($access, $client) ?? throw ProtocolFault::token();
            if ($select && $current['pid'] !== null) {
                throw ProtocolFault::alreadyBound();
            }
            $profile = $select ? $this->profiles->byUuid($profileId) : $this->bound($current);
            if ($select && (!$profile || $profile['player']->uid !== $current['user']->uid)) {
                throw ProtocolFault::token();
            }
            $grant = $this->sessions->rotate($current, $profile ? $profile['player']->pid : null);
            if ($profile) {
                $grant['selectedProfile'] = $profile['identity'];
            }
            if ($includeUser) {
                $grant['user'] = $this->profiles->userIdentity($current['user']);
            }

            return $grant;
        });

        return $this->json($grant);
    }

    private function validate(#[SensitiveParameter] stdClass $input): Response
    {
        $current = $this->sessions->current($this->access($input), $this->client($input)) ?? throw ProtocolFault::token();
        $this->bound($current);

        return $this->empty();
    }

    private function invalidate(#[SensitiveParameter] stdClass $input): Response
    {
        $access = $this->access($input);
        $this->security->serialized(fn () => $this->sessions->invalidate($access));

        return $this->empty();
    }

    private function join(#[SensitiveParameter] stdClass $input, string $source): Response
    {
        $access = $this->access($input);
        $uuid = $this->uuid($this->string($input, 'selectedProfile', 32));
        $serverId = $this->serverId($this->string($input, 'serverId', 128));
        $this->profiles->assertConfigured();
        $this->security->serialized(function () use ($access, $uuid, $serverId, $source): void {
            $current = $this->sessions->current($access) ?? throw ProtocolFault::token();
            $profile = $this->bound($current);
            if (!$profile || !hash_equals($profile['identity']['id'], $uuid)) {
                throw ProtocolFault::token();
            }
            $this->sessions->join($current, $serverId, $profile['identity']['name'], $source);
        });

        return $this->empty();
    }

    private function hasJoined(array $query): Response
    {
        $name = $query['username'] ?? '';
        $source = $query['ip'] ?? null;
        $serverId = $query['serverId'] ?? '';
        if (!Profiles::validName($name) || !$this->validServerId($serverId)
            || ($source !== null && filter_var($source, FILTER_VALIDATE_IP) === false)) {
            return $this->empty();
        }
        $current = $this->sessions->joined($serverId, $name, $source);
        try {
            $profile = $current ? $this->bound($current) : null;
        } catch (ProtocolFault) {
            return $this->empty();
        }
        if (!$profile || $profile['identity']['name'] !== $name) {
            return $this->empty();
        }

        return $this->json($this->profiles->full($profile, true));
    }

    private function profile(string $uuid, array $query): Response
    {
        $format = $query['unsigned'] ?? 'true';
        if (!in_array($format, ['true', 'false'], true)) {
            throw ProtocolFault::bad();
        }
        $profile = $this->profiles->byUuid($uuid);

        return $profile ? $this->json($this->profiles->full($profile, $format === 'false')) : $this->empty();
    }

    private function names(#[SensitiveParameter] mixed $input): Response
    {
        if (!is_array($input) || count($input) > self::MAX_NAMES) {
            throw ProtocolFault::bad();
        }
        $results = [];
        $seen = [];
        foreach ($input as $name) {
            if (!is_string($name) || !Profiles::validName($name)) {
                throw ProtocolFault::bad();
            }
            $folded = strtolower($name);
            if (isset($seen[$folded])) {
                continue;
            }
            $seen[$folded] = true;
            $profile = $this->profiles->byName($name);
            if ($profile) {
                $results[] = $profile['identity'];
            }
        }

        return $this->json($results);
    }

    private function texture(string $source, string $digest): Response
    {
        $png = $this->profiles->download($source, $digest);

        return $png === null ? response('', 404, self::NO_STORE) : response($png, 200, self::NO_STORE + [
            'Content-Type' => 'image/png', 'X-Content-Type-Options' => 'nosniff',
        ]);
    }

    private function bound(#[SensitiveParameter] array $current): ?array
    {
        if ($current['pid'] === null) {
            return null;
        }
        $profile = $this->profiles->byPid($current['pid']);
        if (!$profile || $profile['player']->uid !== $current['user']->uid
            || $profile['player']->user->account_version !== $current['user']->account_version) {
            throw ProtocolFault::token();
        }

        return $profile;
    }

    private function payload(#[SensitiveParameter] Request $request): mixed
    {
        $media = strtolower(trim(explode(';', (string) $request->headers->get('Content-Type'), 2)[0]));
        $raw = $request->getContent();
        if ($media !== 'application/json' || $raw === '' || strlen($raw) > self::MAX_BODY) {
            throw ProtocolFault::bad();
        }
        try {
            // Read original bytes: the global web trim/empty-string normalization does not apply to tokens.
            return json_decode($raw, false, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw ProtocolFault::bad();
        }
    }

    private function object(#[SensitiveParameter] Request $request): stdClass
    {
        $input = $this->payload($request);

        return $input instanceof stdClass ? $input : throw ProtocolFault::bad();
    }

    private function query(#[SensitiveParameter] Request $request): array
    {
        $raw = $request->server->get('QUERY_STRING', '');
        if (!is_string($raw) || strlen($raw) > 2048 || substr_count($raw, '&') > 7 || preg_match('/%(?![0-9A-Fa-f]{2})/', $raw)) {
            throw ProtocolFault::bad();
        }
        if ($raw === '') {
            return [];
        }
        $query = [];
        foreach (explode('&', $raw) as $part) {
            [$key, $value] = array_map('urldecode', array_pad(explode('=', $part, 2), 2, ''));
            if (!preg_match('/\A[A-Za-z][A-Za-z0-9_]{0,31}\z/', $key) || array_key_exists($key, $query)) {
                throw ProtocolFault::bad();
            }
            $query[$key] = $value;
        }

        return $query;
    }

    private function string(#[SensitiveParameter] stdClass $object, string $key, int $max, bool $empty = false): string
    {
        $value = $object->{$key} ?? null;
        if (!is_string($value) || (!$empty && $value === '') || strlen($value) > $max) {
            throw ProtocolFault::bad();
        }

        return $value;
    }

    private function access(#[SensitiveParameter] stdClass $input): string
    {
        // Well-shaped but unknown tokens reach the store and get the standard invalid-token result.
        return $this->string($input, 'accessToken', 256, true);
    }

    private function client(#[SensitiveParameter] stdClass $input): ?string
    {
        return property_exists($input, 'clientToken') ? $this->string($input, 'clientToken', 256, true) : null;
    }

    private function includeUser(#[SensitiveParameter] stdClass $input): bool
    {
        if (!property_exists($input, 'requestUser')) {
            return false;
        }

        return is_bool($input->requestUser) ? $input->requestUser : throw ProtocolFault::bad();
    }

    private function uuid(string $value): string
    {
        return Profiles::validUuid($value) ? strtolower($value) : throw ProtocolFault::bad();
    }

    private function validServerId(string $value): bool
    {
        return strlen($value) >= 1 && strlen($value) <= 128 && preg_match('/\A[^\x00-\x1f\x7f]+\z/u', $value) === 1;
    }

    private function serverId(string $value): string
    {
        return $this->validServerId($value) ? $value : throw ProtocolFault::bad();
    }

    private function fail(ProtocolFault $error): Response
    {
        return $this->json(['error' => $error->protocolError, 'errorMessage' => $error->getMessage()], $error->status);
    }

    private function empty(): Response
    {
        return response('', 204, self::NO_STORE);
    }

    private function json(#[SensitiveParameter] array $body, int $status = 200): Response
    {
        return response()->json($body, $status, self::NO_STORE + ['Content-Type' => 'application/json; charset=utf-8'], JSON_UNESCAPED_SLASHES);
    }
}
