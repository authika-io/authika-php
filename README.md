# Authika PHP backend SDK

This Composer library verifies one synthetic Authika sign-in against the
[local demo issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md).
It trusts only the two loopback fixtures, east and west. Anyone on the same
host can impersonate a demo identity. Run in isolation without real credentials.

## Install from a local checkout

Use PHP 8.2+ with OpenSSL, HTTP streams enabled and Composer 2. In your
application, point Composer at the extracted SDK directory. Set the path
repository version explicitly when using a source ZIP without Git metadata.

```sh
composer config repositories.authika '{"type":"path","url":"../authika-php","options":{"versions":{"authika/authika-php":"dev-main"}}}'
composer require authika/authika-php:dev-main
```

## Handle a callback

Verify state, browser binding, issuer and PKCE in your callback handler.
Atomically consume the server-side transaction before exchanging its code.
Load the public JWKS from the configured realm's trusted snapshot. Never
accept keys, issuer or audience from the callback. Use only tokens obtained
directly from the token endpoint.

```php
use Authika\Login;

$login = new Login(
    'http://127.0.0.1:8081/east',
    'east-web',
    $trustedEastJwks,
    $pendingNonce,
    timeout: 3.0
);
$subject = $login->verify($tokens['id_token'], $tokens['access_token']);
```

The login checks RS256, key ID, issuer, exact audience, nonce, subject,
issuance time and expiry. It sends the opaque access token only to that
realm's UserInfo route and requires the same subject. Redirects are
disabled. The timeout applies to socket operations. Bound total execution
time separately. A failure consumes the login. Require fresh authorization
instead of retrying the same callback. Do not log request data or traces.

## Symfony integration

Register a stateless service in the application under its usual autowired
`App` namespace. Keep the mutable login local to the method, even with
long-lived workers. This example uses a trusted east-only configuration.

```php
namespace App\Security;

use Authika\Login;
use Symfony\Component\Security\Core\Exception\AuthenticationException;

final class EastCallback
{
    public function __invoke(
        array $trustedEastJwks,
        #[\SensitiveParameter] string $expectedNonce,
        #[\SensitiveParameter] array $tokens
    ): string {
        try {
            $login = new Login('http://127.0.0.1:8081/east', 'east-web', $trustedEastJwks, $expectedNonce);
            return $login->verify($tokens['id_token'] ?? '', $tokens['access_token'] ?? '');
        } catch (\InvalidArgumentException|\RuntimeException|\TypeError) {
            throw new AuthenticationException('Sign-in failed');
        }
    }
}
```

Call this service from the authenticator after the transaction checks above.
Resolve users by the pair of configured issuer and verified subject. Creating
a new Login for a replayed transaction defeats object-local replay protection.
A shared atomic transaction store is required across workers.

## Testing and limits

Run `composer install`, `composer test` and `composer audit --locked` in the
SDK root. The exact JWT dependency version is intentional. Review library
updates and rerun tests before changing it. The isolated test process
generates disposable signing keys and simulates a UserInfo outage.

`php tests/live.php` accepts a single synthetic JSON object on stdin with
`issuer`, `audience`, `nonce`, `jwks`, `id_token` and `access_token`. The
runner checks the fixture subject and rejects reuse. Keep tokens out of
command arguments and shell history.

Key rotation uses explicit replacement of the trusted single-key snapshot.
Discard pending transactions when retiring a key. Automatic key discovery,
distributed replay prevention, framework session management and admin
operations are outside this demo. Human security review is required before
extending it to production. Related issue [#150](https://github.com/authika-io/authika/issues/150).
