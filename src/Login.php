<?php
declare(strict_types=1);

namespace Authika;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/** Single-use callback for one server-held state/PKCE transaction. */
final class Login
{
    private readonly Key $key;
    private readonly string $kid;

    public function __construct(
        private readonly string $issuer,
        private readonly string $audience,
        array $jwks,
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

        $keys = $jwks['keys'] ?? null;
        $key = is_array($keys) && array_keys($keys) === [0] ? $keys[0] : null;
        if (!is_array($key) || !self::text($key['kid'] ?? null)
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
            $this->key = JWK::parseKey($key, 'RS256');
            $this->kid = $key['kid'];
        } catch (Throwable) {
            throw new InvalidArgumentException('Invalid signing key');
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
            $header = new \stdClass();
            $claims = JWT::decode($idToken, $this->key, $header);
        } catch (Throwable) {
            throw new RuntimeException('Login rejected');
        }
        $now = time();
        if (count((array) $header) !== 3 || ($header->typ ?? null) !== 'JWT'
            || ($header->kid ?? null) !== $this->kid || ($header->alg ?? null) !== 'RS256'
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
        try {
            $context = stream_context_create(['http' => [
                'method' => 'GET',
                'header' => ['Authorization: Bearer ' . $token, 'Connection: close'],
                'timeout' => $this->timeout,
                'follow_location' => 0,
                'max_redirects' => 0,
                'ignore_errors' => true,
            ]]);
            $body = @file_get_contents($this->issuer . '/userinfo', false, $context, 0, 4097);
            $headers = function_exists('http_get_last_response_headers')
                ? http_get_last_response_headers() : $http_response_header;
            if ($body === false || strlen($body) > 4096
                || !preg_match('~^HTTP/1\.[01] 200(?: |$)~', $headers[0] ?? '')
                || json_decode($body, true, 4, JSON_THROW_ON_ERROR) !== ['sub' => $subject]) {
                throw new RuntimeException();
            }
        } catch (Throwable) {
            throw new RuntimeException('UserInfo rejected or unavailable');
        }
    }
}
