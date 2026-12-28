<?php
declare(strict_types=1);

namespace Authika;

use RuntimeException;
use SensitiveParameter;

/** A signed-in person. Keep it between requests with save and SignIn::resume. */
final class Session
{
    /** @internal */
    public function __construct(
        private readonly SignIn $signIn,
        public readonly Identity $identity,
        #[SensitiveParameter] private readonly string $idToken,
        #[SensitiveParameter] private ?string $access,
        #[SensitiveParameter] private ?string $refresh
    ) {}

    private function __clone() {}

    public function __serialize(): array
    {
        throw new RuntimeException('Session cannot be serialized');
    }

    public function __debugInfo(): array
    {
        return ['identity' => $this->identity];
    }

    /** The current access token, or null after the session ended. */
    public function accessToken(): ?string
    {
        return $this->access;
    }

    /**
     * Return a new access token. Any failure ends the session, because the
     * issuer may have used up the token. Save the session again afterwards.
     *
     * @throws LoginRejected
     * @throws IssuerUnavailable
     */
    public function refresh(): string
    {
        $old = $this->end() ?? throw new LoginRejected();
        $answer = $this->signIn->tokens(['grant_type' => 'refresh_token', 'refresh_token' => $old]);
        if ($answer['refresh_token'] === $old) {
            throw new LoginRejected();
        }
        $this->refresh = $answer['refresh_token'];
        return $this->access = $answer['access_token'];
    }

    /**
     * End local access, then the session at the issuer. Remove the saved data first.
     *
     * @throws IssuerUnavailable when the issuer did not confirm it
     */
    public function signOut(): void
    {
        $token = $this->end();
        if ($token !== null) {
            $this->signIn->post('revocation', ['token' => $token]);
        }
    }

    /** Address that also ends the browser session at the issuer. */
    public function signOutUrl(?string $returnTo = null): string
    {
        return $this->signIn->signOutUrl($this->idToken, $returnTo);
    }

    /**
     * Plain data for a server-side session. Protect it like a password.
     *
     * @return array<string, string>
     */
    public function save(): array
    {
        if ($this->access === null || $this->refresh === null) {
            throw new LoginRejected();
        }
        return ['issuer' => $this->identity->issuer, 'audience' => $this->signIn->audience(),
            'subject' => $this->identity->subject, 'id_token' => $this->idToken,
            'access_token' => $this->access, 'refresh_token' => $this->refresh];
    }

    private function end(): ?string
    {
        $token = $this->refresh;
        $this->access = $this->refresh = null;
        return $token;
    }
}
