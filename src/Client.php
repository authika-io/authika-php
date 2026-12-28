<?php
declare(strict_types=1);

namespace Authika;

use Closure;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use InvalidArgumentException;
use SensitiveParameter;
use Throwable;

/** Checks sign-ins of one realm. Issuer and audience must come from trusted configuration. */
final class Client
{
    private const MAX_LIFETIME = 300;
    private const CLOCK_SKEW = 60;
    // HTTPS, or HTTP to a literal loopback address. No query, dot segment or trailing slash.
    private const ISSUER = '~^(https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?|http://(127\.0\.0\.1|\[::1\]))'
        . '(:[0-9]{1,5})?(/[A-Za-z0-9_-]+)*$~D';
    private const DEMO = [
        'http://127.0.0.1:8081/east' => 'east-web',
        'http://127.0.0.1:8081/west' => 'west-web',
    ];

    private KeyCache $cache;
    /** @var ?array<string, Key> */
    private readonly ?array $pinned;

    /**
     * The closures share public keys and the lookup cooldown between PHP
     * requests. Whoever can write to that store controls sign-in.
     *
     * @param ?array $jwks One to three trusted keys, which replace the lookup at the issuer.
     * @param ?Closure(): ?array $load
     * @param ?Closure(array): void $save
     */
    public function __construct(
        public readonly string $issuer,
        public readonly string $audience,
        private readonly float $timeout = 3.0,
        ?array $jwks = null,
        ?Closure $load = null,
        ?Closure $save = null
    ) {
        if (strlen($issuer) > 512 || !preg_match(self::ISSUER, $issuer)) {
            throw new InvalidArgumentException('Invalid issuer');
        }
        if (!self::text($audience)) {
            throw new InvalidArgumentException('Invalid audience');
        }
        if (!is_finite($timeout) || $timeout <= 0 || $timeout > 10) {
            throw new InvalidArgumentException('Invalid timeout');
        }
        $this->pinned = $jwks === null ? null
            : (KeyCache::import($jwks) ?: throw new InvalidArgumentException('Invalid signing key'));
        $this->cache = self::cache($issuer, $timeout, null, $load, $save);
    }

    /**
     * Accept only the two synthetic issuers, each with its own web client.
     *
     * @param ?Closure(): ?array $load
     * @param ?Closure(array): void $save
     */
    public static function demo(
        string $issuer,
        string $audience,
        float $timeout = 3.0,
        ?array $jwks = null,
        ?Closure $load = null,
        ?Closure $save = null
    ): self {
        if ((self::DEMO[$issuer] ?? null) !== $audience) {
            throw new InvalidArgumentException('Invalid issuer');
        }
        $endpoints = ['keys' => $issuer . '/keys', 'userinfo' => $issuer . '/userinfo',
            'authorization' => $issuer . '/authorize', 'token' => $issuer . '/token',
            'revocation' => $issuer . '/revoke'];
        $client = new self($issuer, $audience, $timeout, $jwks);
        $client->cache = self::cache($issuer, $timeout, $endpoints, $load, $save);
        return $client;
    }

    private static function cache(string $issuer, float $timeout, ?array $endpoints, ?Closure $load, ?Closure $save): KeyCache
    {
        return new KeyCache($issuer, $endpoints, $load, $save,
            static fn(string $url): ?array => Http::json($url, $timeout), time(...));
    }

    /** Bind a fresh, unpredictable nonce to one pending authorization. */
    public function login(#[SensitiveParameter] string $nonce): Login
    {
        if (!self::text($nonce)) {
            throw new InvalidArgumentException('Invalid nonce');
        }
        return new Login($this, $nonce);
    }

    /**
     * Check that an access token still belongs to a live session.
     *
     * @throws LoginRejected
     * @throws IssuerUnavailable
     */
    public function userInfo(#[SensitiveParameter] string $accessToken): Identity
    {
        if (!preg_match('/^[A-Za-z0-9_-]{1,256}$/D', $accessToken)) {
            throw new LoginRejected();
        }
        $subject = Http::json($this->cache->locate('userinfo'), $this->timeout, $accessToken)['sub'] ?? null;
        if (!self::text($subject)) {
            throw new LoginRejected();
        }
        return new Identity($this->issuer, $subject);
    }

    /** Handle the whole sign-in. The redirect URI must equal the registered one. */
    public function signIn(
        string $redirectUri,
        TransactionStore $store = new SessionStore(),
        #[SensitiveParameter] ?string $clientSecret = null,
        string $scope = 'openid'
    ): SignIn {
        return new SignIn($this, $redirectUri, $store, $clientSecret, $scope);
    }

    /**
     * Get access tokens for this machine client. The audience is its client ID.
     *
     * The closures share the token between PHP requests. Protect that store
     * like a password.
     *
     * @param ?Closure(): ?array $load
     * @param ?Closure(array): void $save
     */
    public function serviceTokens(
        #[SensitiveParameter] string $clientSecret,
        string $scope,
        ?Closure $load = null,
        ?Closure $save = null
    ): ServiceTokens {
        return new ServiceTokens($this, $clientSecret, $scope, $load, $save);
    }

    /** Check access tokens of requests to this API. The audience is its client ID. */
    public function inspector(#[SensitiveParameter] string $clientSecret): Inspector
    {
        return new Inspector($this, $clientSecret);
    }

    /** @internal */
    public function endpoint(string $name): string
    {
        return $this->cache->locate($name);
    }

    /** @internal */
    public function post(string $name, #[SensitiveParameter] array $form, #[SensitiveParameter] ?string $secret): ?array
    {
        // Form-encoded before joining (RFC 6749 section 2.3.1). Secrets need no encoding.
        return Http::post($this->endpoint($name), $this->timeout, $form,
            $secret === null ? null : urlencode($this->audience) . ':' . $secret);
    }

    /** @internal Use Login::verify, which also consumes the nonce and checks the session. */
    public function check(#[SensitiveParameter] string $idToken, #[SensitiveParameter] string $nonce): Identity
    {
        $parts = explode('.', $idToken);
        if (strlen($idToken) > 8192 || count($parts) !== 3) {
            throw new LoginRejected();
        }
        // Untrusted until the signature is checked. The key ID only selects a published key.
        $header = self::object($parts[0]);
        $kid = $header['kid'] ?? null;
        if (count($header) !== 3 || ($header['alg'] ?? null) !== 'RS256' || ($header['typ'] ?? null) !== 'JWT'
            || !self::text($kid)) {
            throw new LoginRejected();
        }
        $key = $this->pinned === null ? $this->cache->find($kid) : $this->pinned[$kid] ?? null;
        if ($key === null || openssl_verify($parts[0] . '.' . $parts[1], self::bytes($parts[2]),
            $key->getKeyMaterial(), OPENSSL_ALGO_SHA256) !== 1) {
            throw new LoginRejected();
        }
        $claims = self::object($parts[1]);
        $audience = $claims['aud'] ?? null;
        if (is_array($audience) && array_is_list($audience) && count($audience) === 1) {
            $audience = $audience[0];
        }
        $issued = $claims['iat'] ?? null;
        $expires = $claims['exp'] ?? null;
        $starts = array_key_exists('nbf', $claims) ? $claims['nbf'] : 0;
        $now = time();
        if (($claims['iss'] ?? null) !== $this->issuer || $audience !== $this->audience
            || ($claims['nonce'] ?? null) !== $nonce || !self::text($claims['sub'] ?? null)
            || !is_int($issued) || !is_int($expires) || !is_int($starts)
            || $starts > $now + self::CLOCK_SKEW || $issued > $now + self::CLOCK_SKEW || $expires <= $now
            || $expires <= $issued || $expires - $issued > self::MAX_LIFETIME) {
            throw new LoginRejected();
        }
        return new Identity($this->issuer, $claims['sub']);
    }

    private static function text(mixed $value): bool
    {
        return is_string($value) && $value !== '' && strlen($value) <= 256;
    }

    private static function bytes(string $segment): string
    {
        $bytes = JWT::urlsafeB64Decode($segment);
        // Accept only the canonical form.
        return JWT::urlsafeB64Encode($bytes) === $segment ? $bytes : throw new LoginRejected();
    }

    private static function object(string $segment): array
    {
        try {
            $value = json_decode(self::bytes($segment), true, 32);
        } catch (Throwable) {
            $value = null;
        }
        return is_array($value) ? $value : throw new LoginRejected();
    }
}
