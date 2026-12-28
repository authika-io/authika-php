<?php
declare(strict_types=1);

namespace Authika\Symfony;

use Authika\Client;
use Authika\Identity;
use Authika\IssuerUnavailable;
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
    public function __construct(private readonly Client $client) {}

    /** Return the nonce for a new authorization request. It replaces an unfinished one. */
    public function start(SessionInterface $session): string
    {
        $nonce = bin2hex(random_bytes(32));
        $session->set($this->slot(), $nonce);
        return $nonce;
    }

    /**
     * Verify the token response and return the person. Each start allows one attempt.
     *
     * @throws SignInUnavailable when the issuer gives no usable answer
     * @throws AuthenticationException for every other failure, without any detail about the tokens
     */
    public function finish(SessionInterface $session, #[\SensitiveParameter] array $tokens): Identity
    {
        $nonce = $session->remove($this->slot());
        try {
            return $this->client->login($nonce)->verify($tokens['id_token'] ?? null, $tokens['access_token'] ?? null);
        } catch (IssuerUnavailable) {
            throw new SignInUnavailable();
        } catch (InvalidArgumentException|RuntimeException|TypeError) {
            throw new AuthenticationException('Sign-in failed');
        }
    }

    private function slot(): string
    {
        return 'authika.nonce.' . hash('sha256', $this->client->issuer . ' ' . $this->client->audience);
    }
}
