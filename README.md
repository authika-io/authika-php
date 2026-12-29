# Authika PHP backend SDK

This Composer library checks sign-ins of one Authika realm. It is a pre-release
without a human security review, so do not use it for real identities yet.

## Install from a local checkout

Use PHP 8.2+ with the cURL and OpenSSL extensions and Composer 2. In your
application, point Composer at the extracted SDK directory. Set the path
repository version explicitly when using a source ZIP without Git metadata.

```sh
composer config repositories.authika '{"type":"path","url":"../authika-php","options":{"versions":{"authika/authika-php":"dev-main"}}}'
composer require authika/authika-php:dev-main
```

## Sign in

```php
use Authika\Client;

// Issuer and audience come from trusted configuration, never from the callback.
$client = new Client('https://login.example.com/realms/demo', 'web');
$signIn = $client->signIn('https://app.example.com/callback');

// Login page: remember the handle for this browser and redirect to the URL.
session_start();
$start = $signIn->start();
$_SESSION['handle'] = $start->handle;
header('Location: ' . $start->url);

// Callback page: pass the handle and the raw query of the request.
session_start();
$session = $signIn->finish($_SESSION['handle'] ?? null, $_SERVER['QUERY_STRING']);
session_regenerate_id(true);
$_SESSION['authika'] = $session->save();

// Later requests
$session = $signIn->resume($_SESSION['authika']);
$accessToken = $session->refresh();
$_SESSION['authika'] = $session->save();
$session->signOut();
```

- Keep the handle in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie or in the server-side
  session. It ties the callback to the browser that started it.
- `finish` uses up the sign-in, even when it fails. Start again after any error.
- A failed refresh ends the session, because the issuer may already have used up
  the token. Do not refresh the same saved session in two requests at once.
- Save the session on the server after every refresh and protect it like a
  password. Only one process may refresh it at a time.
- Sign-out ends local access at once. `IssuerUnavailable` then means that the issuer
  did not confirm it.
- The default `SessionStore` keeps up to ten pending sign-ins in the PHP session. It
  is atomic only when the session handler locks, as PHP's file handler does. Pass
  your own `TransactionStore` with an atomic `take` otherwise.
- `clientSecret` authenticates an application that has a secret. `scope` starts
  with `openid`, the default.

## Check tokens yourself

Use this when other code handles the redirect and the code exchange.

Verify state, browser binding and PKCE in your callback handler. Atomically
consume the server-side transaction before exchanging its code. Issuer and
audience come from trusted configuration, never from the callback. Use only
tokens obtained directly from the token endpoint.

```php
use Authika\Client;
use Authika\IssuerUnavailable;
use Authika\LoginRejected;

$client = new Client('https://login.example.com/realms/demo', 'web');

try {
    $identity = $client->login($pendingNonce)->verify($tokens['id_token'], $tokens['access_token']);
    // Use both $identity->issuer and $identity->subject for the account key.
} catch (LoginRejected) {
    // The sign-in is invalid.
} catch (IssuerUnavailable) {
    // The issuer gave no usable answer. The person can try again later.
}
```

The call checks the ID token first. Only then does it send the access token to
the issuer and require the same person. `$client->userInfo($accessToken)` checks
again later that the session is alive. A failure consumes the login, so start a
new authorization. Do not log request data or traces.

| Argument | Meaning |
| --- | --- |
| `timeout` | Limit for each whole request, three seconds by default and at most ten |
| `jwks` | One to three trusted keys, which replace the lookup at the issuer |
| `load`, `save` | Shared store for public keys, see below |

The issuer needs HTTPS. HTTP works only on `127.0.0.1` and `[::1]`. Its
endpoints come from the discovery document and must lie below the issuer.
Requests use no redirects, proxies or retries.

ID tokens need RS256, the exact issuer, a sole audience, the nonce, a subject and
a lifetime of at most 300 seconds. Issue times up to 60 seconds ahead are
accepted, because clocks differ. The shared rules are in the
[SDK contract](https://github.com/authika-io/authika/blob/main/docs/sdk-contract.md).

`Client::demo` accepts only the two
[synthetic issuers](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
on port 8081 with their web clients.

## Key rotation

Keys are cached for 60 seconds. Lookups start at most every five seconds, also
for unknown key IDs. All keys of a rotation are accepted. An outage leaves
unexpired keys usable, and an empty or malformed key set clears the cache at
once, so sign-in fails closed. A revoked key can stay trusted for up to 60
seconds when nothing triggers a lookup.

PHP forgets objects between requests, so give the client a shared store. The
closures receive and return a plain array with public keys and endpoints. Protect
that store like configuration, because whoever can write to it controls sign-in.
Simultaneous requests with an empty store can each start one lookup.

```php
// $pool is any PSR-6 pool, such as Symfony's cache.app.
$client = new Client(
    'https://login.example.com/realms/demo',
    'web',
    load: fn () => $pool->getItem('authika.demo')->get(),
    save: fn (array $state) => $pool->save($pool->getItem('authika.demo')->set($state)->expiresAfter(120)),
);
```

## Machine clients

A service without a person gets its own access tokens, and an API checks the
tokens of its callers. In both cases the audience is the client ID of your own
service. So far only the
[synthetic issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
offers this, not the sign-in service.

```php
$tokens = (new Client($issuer, 'east-service'))->serviceTokens($clientSecret, 'demo.read');
$accessToken = $tokens->get();

$inspector = (new Client($issuer, 'east-inspector'))->inspector($apiSecret);
$caller = $inspector->authorize($_SERVER['HTTP_AUTHORIZATION'] ?? null, 'demo.read');
echo $caller->clientId;
```

- `get` keeps the token until 30 seconds before it expires, or half of a
  shorter life. PHP forgets it after the request unless you pass `load` and `save`
  closures as for public keys. Protect that store like a password. An outage leaves an unexpired token usable, and a
  failed request is repeated after five seconds at the earliest.
- `authorize` checks the `Authorization` header and one scope. `inspect` only
  returns what the issuer says about a token: active, client ID and scopes.
- `LoginRejected` means that the token or scope is missing. `IssuerUnavailable` means that
  the issuer gave no clear answer, so grant nothing. Refused credentials of the
  API itself also count as unavailable.
- Inspections are never cached, so a revocation counts at once.

## Admin client

The client manages users and clients of one realm in the
[administration example](https://github.com/authika-io/authika/blob/main/docs/m1-admin.md)
on port 8082. Read the credential from a protected file and never log it.

```php
use Authika\Admin;

$users = (new Admin('east', $credential))->users;
$record = $users->create('alice', 'demo');
$users->disable('alice', $record->version);
foreach ($users->all() as $user) {
    echo $user->id, PHP_EOL;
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
    issuer: https://login.example.com/realms/demo
    audience: web
    # Optional: cache pool for public keys, and limit per request in seconds.
    cache: cache.app
    timeout: 3.0
```

For the local demo set `realm` to `east` or `west` instead of `issuer` and
`audience`. Only then can the `Authika\Admin` service be enabled.

```yaml
authika:
    realm: east
    admin_credential: '%env(trim:file:AUTHIKA_ADMIN_CREDENTIAL_FILE)%'
```

Inject `Authika\Symfony\SignIn` into the login controller and the
authenticator. It keeps a one-use nonce in the browser session.

```php
// When redirecting to the authorization endpoint, next to your state and PKCE values.
$nonce = $this->signIn->start($request->getSession());

// In the authenticator, after checking state and exchanging the code with PKCE.
$identity = $this->signIn->finish($request->getSession(), $tokens);
```

- `finish` throws `SignInUnavailable` when the issuer gives no usable answer and
  Symfony's plain `AuthenticationException` for every other failure. Each `start` allows one attempt, also after a failure or an
  outage.
- Two simultaneous callbacks are only serialized when the session handler
  locks, as PHP's file handler does. With others, such as Redis, consume your
  own transaction atomically first.
- Resolve users by the pair `$identity->issuer` and `$identity->subject`.
- Inject `Authika\Client` to check a session again later.
- Requests share public keys and the lookup cooldown through the cache pool.
  Whoever can write to that pool controls sign-in.
- Inject `Authika\Admin` to manage users and clients. The whole credential
  must come from one environment variable, because Symfony writes literal
  configuration to its cache directory. Credentials of another realm are
  refused.

## Laravel integration

The package contains an optional service provider for Laravel 12 and 13. Laravel
discovers it, and it stays inactive without an issuer.

```sh
# .env
AUTHIKA_ISSUER=https://login.example.com/realms/demo
AUTHIKA_AUDIENCE=web
AUTHIKA_REDIRECT_URI=https://app.example.com/callback
```

```php
use Authika\Identity;

Route::middleware('authika')->get('/account', function (Request $request) {
    return $request->attributes->get(Identity::class)->subject;
});
```

- It adds the routes `/login`, the path of the redirect URI and `/logout`, which accepts
  only POST with `@csrf`. Guarded routes belong to the `web` group.
- The middleware sends browsers without a session to `/login` and answers everyone
  else with 401. A refused sign-in is 403, an unavailable issuer 503.
- A sign-in empties the session and gives it a new ID. Tokens stay in the session on
  the server for one hour at most (`lifetime`). The `cookie` session driver is refused,
  because it would give them to the browser. A sign-out elsewhere takes effect here only
  after that hour. `Authika\Client::userInfo` checks at once.
- Public keys and pending sign-ins are in the cache. Several servers need a shared
  one with an atomic `add`, such as Redis, Memcached or a database. Whoever can write to it
  controls sign-in.
- Inject `Authika\Laravel\WebSignIn` and call `session($request)` for the whole session,
  for example for its access token. Do not refresh it there, because another request can
  use the same one.
- `php artisan vendor:publish --tag=authika-config` copies the settings.
- An application with a client secret sets `AUTHIKA_CLIENT_SECRET`. `php artisan config:cache`
  writes it to `bootstrap/cache` in plain text, so protect that directory.

A complete application in one file is `examples/laravel.php`.

## Testing and limits

Run `composer install`, `composer test` and `composer audit --locked` in the
SDK root. The tests boot a Symfony 7.4 kernel and a Laravel 12 application. The exact JWT dependency version
is intentional. Review library updates and rerun tests before changing it. The isolated test process
generates disposable signing keys and starts PHP's development server on
loopback ports 8081 and 8082, which must be free.

`php tests/live.php` accepts a single synthetic JSON object on stdin with
`issuer`, `audience`, `nonce`, `id_token` and `access_token`. The
runner checks the fixture subject and rejects reuse. `php tests/cases.php` runs
the cases that all backend SDKs share, and `php tests/flow-runner.php` whole sign-ins. Keep tokens out of
command arguments and shell history. `php tests/live-admin.php` exercises a
running administration example.

A ready-made Symfony authenticator is not included. Human security review is required before
production use. Related issue [#150](https://github.com/authika-io/authika/issues/150).
