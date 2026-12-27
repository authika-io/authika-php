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
Never accept keys, issuer or audience from the callback. Use only tokens obtained
directly from the token endpoint.

```php
use Authika\KeyCache;
use Authika\Login;

$eastKeys = new KeyCache('http://127.0.0.1:8081/east');
$login = new Login(
    'http://127.0.0.1:8081/east',
    'east-web',
    $eastKeys,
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

## Key rotation

Keys are cached for 60 seconds. Lookups start at most every five
seconds, also for unknown key IDs, and concurrent callers share one. Both keys
of a rotation are accepted. An outage leaves unexpired keys usable, and an
empty or malformed key set clears the cache at once, so sign-in fails closed.
A revoked key can stay trusted for up to 60 seconds when nothing triggers a
lookup.

PHP forgets objects between requests, so give the cache a shared store. The
closures receive and return a plain array. Protect that store like
configuration, because whoever can write to it controls sign-in. Simultaneous
requests with an empty store can each start one lookup.

```php
// $pool is any PSR-6 pool, such as Symfony's cache.app.
$eastKeys = new KeyCache(
    'http://127.0.0.1:8081/east',
    load: fn () => $pool->getItem('authika.east')->get(),
    save: fn (array $state) => $pool->save($pool->getItem('authika.east')->set($state)->expiresAfter(120)),
);
```

You can pass a trusted JWKS array with one or two keys instead to pin them.

## Admin client

The client manages users and clients of one realm in the
[administration example](https://github.com/authika-io/authika/blob/main/docs/m1-admin.md)
on port 8082. Read the credential from a protected file and never log it.

```php
use Authika\Admin;

$users = (new Admin('east', $credential))->users;
$record = $users->create('alice', 'demo');
$users->disable('alice', $record['version']);
foreach ($users->all() as $user) {
    echo $user['id'], PHP_EOL;
}
```

- Use the narrowest credential. `east-view` can only read. The platform
  operator and credentials of other realms are refused before any request.
- Pages hold up to 100 records in ID order. A page that does not advance is
  rejected, so iteration always ends.
- Reads and listings are tried at most three times with a short backoff.
  Writes are sent once. After `unavailable` a write may
  have been applied, so read the record before trying again.
- `AdminException::$reason` is `invalid`, `unauthorized`, `denied`, `not_found`, `conflict`,
  `unavailable` or `invalid_response`.

Endpoint, limits and error codes come from the generated contract file. Change
the [specification](https://github.com/authika-io/authika/tree/main/api)
and regenerate it instead of editing that file.

## Symfony integration

The package contains an optional bundle for Symfony 7.4. Symfony is not
installed for other users of this library.

```sh
composer require symfony/framework-bundle:^7.4 symfony/security-core:^7.4
```

```php
// config/bundles.php
return [
    Symfony\Bundle\FrameworkBundle\FrameworkBundle::class => ['all' => true],
    Authika\Symfony\AuthikaBundle::class => ['all' => true],
];
```

```yaml
# config/packages/authika.yaml
authika:
    realm: east # or west
    # Optional: cache pool for public keys, and socket timeout in seconds.
    cache: cache.app
    timeout: 3.0
    # Optional: enables the Authika\Admin service.
    admin_credential: '%env(trim:file:AUTHIKA_ADMIN_CREDENTIAL_FILE)%'
```

Inject `Authika\Symfony\SignIn` into the login controller and the
authenticator. It keeps a one-use nonce in the browser session.

```php
// When redirecting to the authorization endpoint, next to your state and PKCE values.
$nonce = $this->signIn->start($request->getSession());

// In the authenticator, after checking state and exchanging the code with PKCE.
$subject = $this->signIn->finish($request->getSession(), $tokens);
```

- `finish` throws Symfony's `AuthenticationException` with the same message for
  every failure. Each `start` allows one attempt, also after a failure or an
  outage.
- Two simultaneous callbacks are only serialized when the session handler
  locks, as PHP's file handler does. With others, such as Redis, consume your
  own transaction atomically first.
- Resolve users by the pair of configured issuer and verified subject.
- Requests share public keys and the lookup cooldown through the cache pool.
  Whoever can write to that pool controls sign-in.
- Inject `Authika\Admin` to manage users and clients. The whole credential
  must come from one environment variable, because Symfony writes literal
  configuration to its cache directory. Credentials of another realm are
  refused.

## Testing and limits

Run `composer install`, `composer test` and `composer audit --locked` in the
SDK root. The tests boot a Symfony 7.4 kernel. The exact JWT dependency version
is intentional. Review library updates and rerun tests before changing it. The isolated test process
generates disposable signing keys and starts PHP's development server on
loopback ports 8081 and 8082, which must be free.

`php tests/live.php` accepts a single synthetic JSON object on stdin with
`issuer`, `audience`, `nonce`, `id_token` and `access_token`. The
runner checks the fixture subject and rejects reuse. Keep tokens out of
command arguments and shell history. `php tests/live-admin.php` exercises a
running administration example.

Distributed replay prevention, code exchange and a ready-made Symfony
authenticator are outside this demo. Human security review is required before
extending it to production. Related issue [#150](https://github.com/authika-io/authika/issues/150).
