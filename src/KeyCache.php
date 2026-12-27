<?php
declare(strict_types=1);

namespace Authika;

use Closure;
use Firebase\JWT\JWK;
use Firebase\JWT\Key;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Public signing keys of one realm.
 *
 * Keys expire after 60 seconds. Lookups start at most every five seconds,
 * including for unknown key IDs. The optional closures keep this state in a
 * store shared by PHP requests. It contains public data, but anyone who can
 * write to it controls sign-in, so protect it like configuration.
 */
final class KeyCache
{
    private const LIFETIME = 60;
    private const COOLDOWN = 5;
    private const ISSUERS = ['http://127.0.0.1:8081/east', 'http://127.0.0.1:8081/west'];

    private Closure $fetch;
    private Closure $clock;
    private ?array $state = null;

    /**
     * @param ?Closure(): ?array $load
     * @param ?Closure(array): void $save
     */
    public function __construct(
        public readonly string $issuer,
        float $timeout = 3.0,
        private readonly ?Closure $load = null,
        private readonly ?Closure $save = null
    ) {
        if (!in_array($issuer, self::ISSUERS, true)) {
            throw new InvalidArgumentException('Invalid issuer');
        }
        if (!is_finite($timeout) || $timeout <= 0 || $timeout > 10) {
            throw new InvalidArgumentException('Invalid timeout');
        }
        $this->clock = time(...);
        $this->fetch = static function (string $url) use ($timeout): ?array {
            [$status, $body] = Http::send($url, $timeout, 16384) ?? [0, ''];
            $answer = $status === 200 ? json_decode($body, true, 8) : null;
            return is_array($answer) ? $answer : null;
        };
    }

    /** @internal */
    public static function forTesting(string $issuer, Closure $fetch, Closure $clock, ?Closure $load, ?Closure $save): self
    {
        $cache = new self($issuer, 3.0, $load, $save);
        $cache->fetch = $fetch;
        $cache->clock = $clock;
        return $cache;
    }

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
            return $fresh ? null : throw new RuntimeException('Issuer unavailable');
        }
        // Record the attempt first so that failures also respect the cooldown.
        $state['retry'] = $now + self::COOLDOWN;
        $this->store($state);
        $answer = ($this->fetch)($this->issuer . '/keys');
        if ($answer === null) {
            throw new RuntimeException('Issuer unavailable');
        }
        // An outage leaves unexpired keys usable. Any answer replaces them.
        try {
            $keys = self::import($answer);
        } catch (InvalidArgumentException) {
            $keys = [];
        }
        $this->store(['jwks' => $keys ? $answer : ['keys' => []], 'until' => $now + self::LIFETIME] + $state);
        return $keys[$kid] ?? null;
    }

    private function restore(int $now): array
    {
        $state = $this->state;
        if ($this->load !== null) {
            try {
                $state = ($this->load)() ?? $state;
                if ($state !== null) {
                    self::import($state['jwks'] ?? null);
                }
            } catch (Throwable) {
                $state = null;
            }
        }
        // Never trust a stored deadline beyond what this class would have written.
        if (!is_array($state) || ($state['issuer'] ?? null) !== $this->issuer
            || !is_int($state['until'] ?? null) || $state['until'] > $now + self::LIFETIME
            || !is_int($state['retry'] ?? null) || $state['retry'] > $now + self::COOLDOWN) {
            return ['issuer' => $this->issuer, 'jwks' => ['keys' => []], 'until' => 0, 'retry' => 0];
        }
        return $state;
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
     * Accept at most two distinct keys and reject the whole set otherwise.
     *
     * @internal
     * @return array<string, Key>
     */
    public static function import(mixed $jwks): array
    {
        $set = is_array($jwks) ? $jwks['keys'] ?? null : null;
        if (!is_array($set) || !array_is_list($set) || count($set) > 2) {
            throw new InvalidArgumentException('Invalid signing key');
        }
        $keys = [];
        foreach ($set as $key) {
            if (!is_array($key) || !is_string($key['kid'] ?? null) || $key['kid'] === ''
                || strlen($key['kid']) > 256 || isset($keys[$key['kid']])
                || ($key['kty'] ?? null) !== 'RSA'
                || ($key['alg'] ?? 'RS256') !== 'RS256'
                || ($key['use'] ?? 'sig') !== 'sig'
                || ($key['key_ops'] ?? ['verify']) !== ['verify']
                || array_intersect(['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'], array_keys($key))
                || !is_string($key['n'] ?? null) || !is_string($key['e'] ?? null)
                || !preg_match('/^[a-zA-Z0-9_-]{342,1366}$/D', $key['n'])
                || !preg_match('/^[a-zA-Z0-9_-]{1,12}$/D', $key['e'])) {
                throw new InvalidArgumentException('Invalid signing key');
            }
            try {
                $keys[$key['kid']] = JWK::parseKey($key, 'RS256');
            } catch (Throwable) {
                throw new InvalidArgumentException('Invalid signing key');
            }
        }
        return $keys;
    }
}
