<?php
declare(strict_types=1);

namespace Authika;

use RuntimeException;

/** One pending sign-in for one server-held state and PKCE transaction. Obtain it from Client::login. */
final class Login
{
    /** @internal */
    public function __construct(
        private readonly Client $client,
        #[\SensitiveParameter] private string $nonce
    ) {}

    private function __clone() {}

    public function __serialize(): array
    {
        throw new RuntimeException('Login cannot be serialized');
    }

    public function __debugInfo(): array
    {
        return ['issuer' => $this->client->issuer, 'audience' => $this->client->audience];
    }

    /**
     * Consume this login, check the ID token and then the session.
     *
     * @throws LoginRejected when the sign-in is invalid
     * @throws IssuerUnavailable when the issuer gives no usable answer
     */
    public function verify(
        #[\SensitiveParameter] string $idToken,
        #[\SensitiveParameter] string $accessToken
    ): Identity {
        $nonce = $this->nonce;
        $this->nonce = '';
        if ($nonce === '') {
            throw new LoginRejected();
        }
        $identity = $this->client->check($idToken, $nonce);
        if ($this->client->userInfo($accessToken)->subject !== $identity->subject) {
            throw new LoginRejected();
        }
        return $identity;
    }
}
