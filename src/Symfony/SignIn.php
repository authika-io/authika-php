<?php
declare(strict_types=1);

namespace Authika\Symfony;

use Authika\KeyCache;
use Authika\Login;
use InvalidArgumentException;
use RuntimeException;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use TypeError;

/**
 * Sign-in for the configured realm, bound to the browser session.
 *
 * The application still owns state, PKCE and the code exchange.
 */
final class SignIn
{
    /** @internal */
    public function __construct(
        private readonly string $issuer,
        private readonly string $audience,
        private readonly KeyCache $keys,
        private readonly float $timeout
    ) {}

    /** Return the nonce for a new authorization request. It replaces an unfinished one. */
    public function start(SessionInterface $session): string
    {
        $nonce = bin2hex(random_bytes(32));
        $session->set($this->slot(), $nonce);
        return $nonce;
    }

    /**
     * Verify the token response and return the subject. Each start allows one attempt.
     *
     * @throws AuthenticationException without any detail about the tokens
     */
    public function finish(SessionInterface $session, #[\SensitiveParameter] array $tokens): string
    {
        $nonce = $session->remove($this->slot());
        try {
            $login = new Login($this->issuer, $this->audience, $this->keys, $nonce, $this->timeout);
            return $login->verify($tokens['id_token'] ?? null, $tokens['access_token'] ?? null);
        } catch (InvalidArgumentException|RuntimeException|TypeError) {
            throw new AuthenticationException('Sign-in failed');
        }
    }

    private function slot(): string
    {
        return 'authika.nonce.' . $this->audience;
    }
}
