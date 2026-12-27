<?php
declare(strict_types=1);

namespace Authika;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/** Single-use callback for one server-held state/PKCE transaction. */
final class Login
{
    /** @var KeyCache|array<string, Key> */
    private readonly KeyCache|array $keys;

    /** @param KeyCache|array $jwks A cache that follows rotation, or a trusted key set to pin. */
    public function __construct(
        private readonly string $issuer,
        private readonly string $audience,
        KeyCache|array $jwks,
        #[\SensitiveParameter] private string $nonce,
        private readonly float $timeout = 3.0
    ) {
        $clients = [
            'http://127.0.0.1:8081/east' => 'east-web',
            'http://127.0.0.1:8081/west' => 'west-web',
        ];
        if (($clients[$issuer] ?? null) !== $audience || !self::text($nonce)
            || !is_finite($timeout) || $timeout <= 0 || $timeout > 10) {
            throw new InvalidArgumentException('Invalid transaction');
        }

        if ($jwks instanceof KeyCache) {
            if ($jwks->issuer !== $issuer) {
                throw new InvalidArgumentException('Invalid transaction');
            }
            $this->keys = $jwks;
        } else {
            $this->keys = KeyCache::import($jwks)
                ?: throw new InvalidArgumentException('Invalid signing key');
        }
    }

    private static function text(mixed $value): bool
    {
        return is_string($value) && strlen($value) > 0 && strlen($value) <= 256;
    }

    private function __clone() {}

    public function __serialize(): array
    {
        throw new RuntimeException('Login cannot be serialized');
    }

    public function __debugInfo(): array
    {
        return ['issuer' => $this->issuer, 'audience' => $this->audience];
    }

    public function verify(
        #[\SensitiveParameter] string $idToken,
        #[\SensitiveParameter] string $accessToken
    ): string {
        $nonce = $this->nonce;
        $this->nonce = '';
        if ($nonce === '' || strlen($idToken) > 8192
            || !preg_match('/^[A-Za-z0-9_-]{1,256}$/D', $accessToken)) {
            throw new RuntimeException('Login rejected');
        }

        try {
            // Untrusted until the signature is checked. It only selects a published key.
            $kid = json_decode(JWT::urlsafeB64Decode(strstr($idToken, '.', true) ?: ''), true, 4)['kid'] ?? null;
        } catch (Throwable) {
            $kid = null;
        }
        if (!self::text($kid)) {
            throw new RuntimeException('Login rejected');
        }
        $key = $this->keys instanceof KeyCache ? $this->keys->find($kid) : $this->keys[$kid] ?? null;
        if ($key === null) {
            throw new RuntimeException('Login rejected');
        }
        try {
            $header = new \stdClass();
            $claims = JWT::decode($idToken, $key, $header);
        } catch (Throwable) {
            throw new RuntimeException('Login rejected');
        }
        $now = time();
        if (count((array) $header) !== 3 || ($header->typ ?? null) !== 'JWT'
            || ($header->kid ?? null) !== $kid || ($header->alg ?? null) !== 'RS256'
            || ($claims->iss ?? null) !== $this->issuer || ($claims->aud ?? null) !== $this->audience
            || ($claims->nonce ?? null) !== $nonce || !self::text($claims->sub ?? null)
            || !is_int($claims->iat ?? null) || !is_int($claims->exp ?? null)
            || $claims->iat > $now || $claims->exp <= $now || $claims->exp - $claims->iat > 120) {
            throw new RuntimeException('Login rejected');
        }
        $this->checkUserInfo($accessToken, $claims->sub);
        return $claims->sub;
    }

    private function checkUserInfo(#[\SensitiveParameter] string $token, string $subject): void
    {
        $answer = Http::send($this->issuer . '/userinfo', $this->timeout, 4096, $token);
        if ($answer === null || $answer[0] !== 200 || json_decode($answer[1], true, 4) !== ['sub' => $subject]) {
            throw new RuntimeException('UserInfo rejected or unavailable');
        }
    }
}
