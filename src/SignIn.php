<?php
declare(strict_types=1);

namespace Authika;

use InvalidArgumentException;
use SensitiveParameter;

/** Handles whole sign-ins of one application. Obtain it from Client::signIn. */
final class SignIn
{
    private const LIFETIME = 600;

    /** @internal */
    public function __construct(
        private readonly Client $client,
        private readonly string $redirectUri,
        private readonly TransactionStore $store,
        #[SensitiveParameter] private readonly ?string $clientSecret,
        private readonly string $scope
    ) {
        self::redirect($redirectUri);
        if (strlen($scope) > 256 || !preg_match('/^openid( [a-z_]+)*$/D', $scope)
            || ($clientSecret !== null && !self::opaque($clientSecret))) {
            throw new InvalidArgumentException('Invalid sign-in options');
        }
    }

    /** Create a sign-in for one browser and redirect it to the URL of the result. */
    public function start(): Start
    {
        $url = $this->client->endpoint('authorization');
        [$handle, $state, $nonce, $verifier] = array_map(
            static fn(): string => self::encode(random_bytes(32)), range(1, 4));
        $this->store->put($handle, ['state' => $state, 'nonce' => $nonce, 'verifier' => $verifier], self::LIFETIME);
        return new Start($url . '?' . http_build_query([
            'client_id' => $this->client->audience,
            'redirect_uri' => $this->redirectUri,
            'response_type' => 'code',
            'scope' => $this->scope,
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge_method' => 'S256',
            'code_challenge' => self::encode(hash('sha256', $verifier, true)),
        ]), $handle);
    }

    /**
     * Finish with the handle of this browser and the raw query of the callback,
     * which is $_SERVER['QUERY_STRING'].
     *
     * @throws LoginRejected
     * @throws IssuerUnavailable
     */
    public function finish(#[SensitiveParameter] ?string $handle, #[SensitiveParameter] string $query): Session
    {
        // Consumed before anything else, so that a failed callback cannot be repeated.
        $pending = $handle !== null && self::opaque($handle) ? $this->store->take($handle) : null;
        if ($pending === null) {
            throw new LoginRejected();
        }
        $fields = self::fields($query);
        if (!hash_equals($pending['state'], self::only($fields, 'state'))
            || self::only($fields, 'iss') !== $this->client->issuer || isset($fields['error'])) {
            throw new LoginRejected();
        }
        $answer = $this->tokens([
            'grant_type' => 'authorization_code',
            'code' => self::only($fields, 'code'),
            'code_verifier' => $pending['verifier'],
            'redirect_uri' => $this->redirectUri,
        ]);
        $idToken = $answer['id_token'] ?? null;
        if (!is_string($idToken)) {
            throw new LoginRejected();
        }
        $identity = $this->client->login($pending['nonce'])->verify($idToken, $answer['access_token']);
        return new Session($this, $identity, $idToken, $answer['access_token'], $answer['refresh_token']);
    }

    /** Continue with data from Session::save. Only one request may refresh at a time. */
    public function resume(#[SensitiveParameter] array $saved): Session
    {
        foreach (['issuer', 'audience', 'subject', 'id_token', 'access_token', 'refresh_token'] as $name) {
            if (!is_string($saved[$name] ?? null) || $saved[$name] === '') {
                throw new LoginRejected();
            }
        }
        if ($saved['issuer'] !== $this->client->issuer || $saved['audience'] !== $this->client->audience
            || !self::opaque($saved['access_token']) || !self::opaque($saved['refresh_token'])) {
            throw new LoginRejected();
        }
        return new Session($this, new Identity($saved['issuer'], $saved['subject']), $saved['id_token'],
            $saved['access_token'], $saved['refresh_token']);
    }

    /** @internal */
    public function audience(): string
    {
        return $this->client->audience;
    }

    /** @internal */
    public function signOutUrl(#[SensitiveParameter] string $idToken, ?string $returnTo): string
    {
        $fields = ['id_token_hint' => $idToken];
        if ($returnTo !== null) {
            $fields['post_logout_redirect_uri'] = self::redirect($returnTo);
        }
        return $this->client->endpoint('endSession') . '?' . http_build_query($fields);
    }

    /** Send a form once. A lost answer may have consumed the code or token. @internal */
    public function post(string $endpoint, #[SensitiveParameter] array $form): ?array
    {
        if ($this->clientSecret === null) {
            $form['client_id'] = $this->client->audience;
        }
        return $this->client->post($endpoint, $form, $this->clientSecret);
    }

    /** @internal */
    public function tokens(#[SensitiveParameter] array $form): array
    {
        $answer = $this->post('token', $form);
        $type = $answer['token_type'] ?? null;
        if (!is_string($type) || strtolower($type) !== 'bearer' || !self::opaque($answer['access_token'] ?? null)
            || !self::opaque($answer['refresh_token'] ?? null)) {
            throw new LoginRejected();
        }
        return $answer;
    }

    private static function opaque(mixed $value): bool
    {
        return is_string($value) && preg_match('/^[A-Za-z0-9_-]{1,256}$/D', $value) === 1;
    }

    private static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    private static function redirect(string $value): string
    {
        $url = preg_match('/^[!-~]{1,2048}$/D', $value) ? parse_url($value) : false;
        $host = $url['host'] ?? '';
        $loopback = ($url['scheme'] ?? '') === 'http' && in_array($host, ['127.0.0.1', '[::1]'], true);
        if (!is_array($url) || $host === '' || isset($url['user']) || str_contains($value, '#')
            || str_contains($value, '\\') || !($url['scheme'] === 'https' || $loopback)) {
            throw new InvalidArgumentException('Invalid redirect URI');
        }
        return $value;
    }

    /** Keep repeated parameters, which PHP's own parser would drop. @return array<string, list<string>> */
    private static function fields(#[SensitiveParameter] string $query): array
    {
        $fields = [];
        foreach (explode('&', substr($query, 0, 8193)) as $pair) {
            [$name, $value] = explode('=', $pair, 2) + [1 => ''];
            $fields[urldecode($name)][] = urldecode($value);
        }
        return $fields;
    }

    private static function only(#[SensitiveParameter] array $fields, string $name): string
    {
        $values = $fields[$name] ?? [];
        if (count($values) !== 1 || $values[0] === '' || strlen($values[0]) > 2048) {
            throw new LoginRejected();
        }
        return $values[0];
    }
}
