<?php
declare(strict_types=1);

namespace Authika;

use InvalidArgumentException;
use SensitiveParameter;

/**
 * Checks tokens of requests to an API. Obtain it from Client::inspector.
 *
 * Results are never cached, so a revocation counts at once.
 */
final class Inspector
{
    private readonly Endpoint $endpoint;

    /** @internal */
    public function __construct(Client $client, #[SensitiveParameter] string $clientSecret)
    {
        if (!Endpoint::opaque($clientSecret)) {
            throw new InvalidArgumentException('Invalid client options');
        }
        $this->endpoint = new Endpoint($client, $clientSecret);
    }

    /** @throws IssuerUnavailable also when the answer is unclear */
    public function inspect(#[SensitiveParameter] string $token): Inspection
    {
        if (!Endpoint::opaque($token)) {
            return new Inspection(false, null, []);
        }
        try {
            $answer = $this->endpoint->post('introspection', ['token' => $token]);
        } catch (LoginRejected) {
            // Refused credentials say nothing about the token.
            throw new IssuerUnavailable();
        }
        if (($answer['active'] ?? null) === false) {
            return new Inspection(false, null, []);
        }
        $client = $answer['client_id'] ?? null;
        $scopes = isset($answer['scope']) ? Endpoint::scopes($answer['scope']) : [];
        if (($answer['active'] ?? null) !== true || !is_string($client) || $client === '' || strlen($client) > 256
            || $scopes === null) {
            throw new IssuerUnavailable();
        }
        return new Inspection(true, $client, $scopes);
    }

    /**
     * Check the Authorization header of a request and one required scope.
     *
     * @throws LoginRejected
     * @throws IssuerUnavailable
     */
    public function authorize(#[SensitiveParameter] ?string $header, string $scope): Inspection
    {
        if (!preg_match('/^bearer ([A-Za-z0-9_-]{1,256})$/iD', $header ?? '', $match)) {
            throw new LoginRejected();
        }
        $found = $this->inspect($match[1]);
        if (!$found->active || !in_array($scope, $found->scopes, true)) {
            throw new LoginRejected();
        }
        return $found;
    }
}
