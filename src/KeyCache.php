<?php
declare(strict_types=1);

namespace Authika;

use Closure;
use Firebase\JWT\JWK;
use Firebase\JWT\Key;
use Throwable;

/**
 * Endpoints and public signing keys of one realm. Obtain sign-ins from Client.
 *
 * Keys expire after 60 seconds. Lookups start at most every five seconds,
 * including for unknown key IDs. The optional closures keep this state in a
 * store shared by PHP requests. It contains public data, but anyone who can
 * write to it controls sign-in, so protect it like configuration.
 *
 * @internal
 */
final class KeyCache
{
    private const LIFETIME = 60;
    private const COOLDOWN = 5;
    private const MAX_KEYS = 3;
    private const NAMES = ['keys' => 'jwks_uri', 'userinfo' => 'userinfo_endpoint',
        'authorization' => 'authorization_endpoint', 'token' => 'token_endpoint',
        'revocation' => 'revocation_endpoint', 'endSession' => 'end_session_endpoint',
        'introspection' => 'introspection_endpoint'];

    private ?array $state = null;

    /**
     * @param ?array<string, string> $endpoints Fixed endpoints, or null to discover them.
     * @param ?Closure(): ?array $load
     * @param ?Closure(array): void $save
     * @param Closure(string): ?array $fetch
     * @param Closure(): int $clock
     */
    public function __construct(
        private readonly string $issuer,
        private readonly ?array $endpoints,
        private readonly ?Closure $load,
        private readonly ?Closure $save,
        private readonly Closure $fetch,
        private readonly Closure $clock
    ) {}

    /** Return the key, or null when the issuer does not publish it. */
    public function find(string $kid): ?Key
    {
        $now = ($this->clock)();
        $state = $this->restore($now);
        $fresh = $now < $state['until'];
        $keys = $fresh ? self::import($state['jwks']) : [];
        if (isset($keys[$kid])) {
            return $keys[$kid];
        }
        if ($now < $state['retry']) {
            return $fresh ? null : throw new IssuerUnavailable();
        }
        // Record the attempt first so that failures also respect the cooldown.
        $state['retry'] = $now + self::COOLDOWN;
        $this->store($state);
        $url = $this->locate('keys');
        // An outage leaves unexpired keys usable. Any 200 answer replaces them.
        $answer = $this->fetch($url);
        $keys = self::import($answer) ?? [];
        $this->store(['jwks' => $keys ? $answer : ['keys' => []], 'until' => $now + self::LIFETIME]
            + $this->restore($now));
        return $keys[$kid] ?? null;
    }

    /** Return an endpoint. A configured issuer is asked once, and only endpoints below it are accepted. */
    public function locate(string $name): string
    {
        if ($this->endpoints !== null) {
            return $this->endpoints[$name] ?? throw new IssuerUnavailable();
        }
        $now = ($this->clock)();
        $state = $this->restore($now);
        if ($state['endpoints'] === null) {
            if ($now < $state['probe']) {
                throw new IssuerUnavailable();
            }
            $state['probe'] = $now + self::COOLDOWN;
            $this->store($state);
            $answer = $this->fetch($this->issuer . '/.well-known/openid-configuration');
            $found = array_map(static fn(string $name): mixed => $answer[$name] ?? null, self::NAMES);
            if (($answer['issuer'] ?? null) !== $this->issuer || !$this->usable($found)) {
                throw new IssuerUnavailable();
            }
            $state['endpoints'] = $found;
            $this->store($state);
        }
        return self::below($this->issuer, $state['endpoints'][$name] ?? null)
            ? $state['endpoints'][$name] : throw new IssuerUnavailable();
    }

    private function fetch(string $url): ?array
    {
        try {
            return ($this->fetch)($url);
        } catch (LoginRejected) {
            throw new IssuerUnavailable();
        }
    }

    private function usable(mixed $endpoints): bool
    {
        return is_array($endpoints) && self::below($this->issuer, $endpoints['keys'] ?? null)
            && self::below($this->issuer, $endpoints['userinfo'] ?? null);
    }

    private static function below(string $issuer, mixed $url): bool
    {
        return is_string($url) && str_starts_with($url, $issuer)
            && preg_match('~^(/[A-Za-z0-9_-]+)+$~D', substr($url, strlen($issuer))) === 1;
    }

    private function restore(int $now): array
    {
        $state = $this->state;
        if ($this->load !== null) {
            try {
                $state = ($this->load)() ?? $state;
            } catch (Throwable) {
                $state = null;
            }
        }
        // Never trust a stored deadline beyond what this class would have written.
        if (!is_array($state) || ($state['issuer'] ?? null) !== $this->issuer
            || self::import($state['jwks'] ?? null) === null
            || (isset($state['endpoints']) && !$this->usable($state['endpoints']))
            || !is_int($state['until'] ?? null) || $state['until'] > $now + self::LIFETIME
            || !is_int($state['retry'] ?? null) || $state['retry'] > $now + self::COOLDOWN
            || !is_int($state['probe'] ?? null) || $state['probe'] > $now + self::COOLDOWN) {
            return ['issuer' => $this->issuer, 'endpoints' => null, 'jwks' => ['keys' => []],
                'until' => 0, 'retry' => 0, 'probe' => 0];
        }
        return $state + ['endpoints' => null];
    }

    private function store(array $state): void
    {
        $this->state = $state;
        try {
            if ($this->save !== null) {
                ($this->save)($state);
            }
        } catch (Throwable) {
            // This process keeps its own copy.
        }
    }

    /**
     * Accept up to three keys, as published during a rotation. Return null for
     * the whole set otherwise.
     *
     * @return ?array<string, Key>
     */
    public static function import(mixed $jwks): ?array
    {
        $set = is_array($jwks) ? $jwks['keys'] ?? null : null;
        if (!is_array($set) || !array_is_list($set) || count($set) > self::MAX_KEYS) {
            return null;
        }
        $keys = [];
        foreach ($set as $key) {
            if (!is_array($key) || !is_string($key['kid'] ?? null) || $key['kid'] === ''
                || strlen($key['kid']) > 256 || isset($keys[$key['kid']])
                || ($key['kty'] ?? null) !== 'RSA' || ($key['e'] ?? null) !== 'AQAB'
                || (array_key_exists('alg', $key) && $key['alg'] !== 'RS256')
                || (array_key_exists('use', $key) && $key['use'] !== 'sig')
                || (array_key_exists('key_ops', $key)
                    && (!is_array($key['key_ops']) || !in_array('verify', $key['key_ops'], true)))
                || array_intersect(['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'], array_keys($key))
                || !is_string($key['n'] ?? null) || !preg_match('/^[a-zA-Z0-9_-]{342,683}$/D', $key['n'])) {
                return null;
            }
            try {
                $public = JWK::parseKey(['kty' => 'RSA', 'n' => $key['n'], 'e' => 'AQAB'], 'RS256');
                $bits = openssl_pkey_get_details($public->getKeyMaterial())['bits'] ?? 0;
            } catch (Throwable) {
                return null;
            }
            if ($bits < 2048 || $bits > 4096) {
                return null;
            }
            $keys[$key['kid']] = $public;
        }
        return $keys;
    }
}
