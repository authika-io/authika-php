<?php
declare(strict_types=1);

// Included by unit.php after flow.php. Runs a real Laravel application against the fixture servers.
use Authika\Client;
use Authika\Identity;
use Authika\Laravel\AuthikaServiceProvider;
use Authika\Laravel\CacheStore;
use Authika\Laravel\WebSignIn;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Bootstrap\LoadConfiguration;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Route;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\Response;

$laravel = sys_get_temp_dir() . '/authika-laravel-' . bin2hex(random_bytes(8));
(new Filesystem())->mkdir(array_map(fn(string $path): string => "$laravel/$path", ['bootstrap/cache', 'config',
    'storage/framework/sessions', 'storage/framework/cache/data', 'storage/framework/views', 'storage/logs']), 0700);
register_shutdown_function(fn() => (new Filesystem())->remove($laravel));
$settings = ['issuer' => $east, 'audience' => 'east-web', 'redirect_uri' => $callback];
$appKey = 'base64:' . base64_encode(random_bytes(32));

// Every call stands for a new PHP request. Only files are shared.
$launch = function (array $change = [], array $framework = []) use ($laravel, $settings, $appKey): Application {
    Facade::clearResolvedInstances();
    $app = Application::configure($laravel)->withProviders([AuthikaServiceProvider::class], false)
        ->withRouting(using: function (): void {
            Route::middleware(['web', 'authika'])->any('/', fn(Request $request, WebSignIn $signIn): string =>
                $request->attributes->get(Identity::class)->subject . ' ' . $signIn->session($request)->accessToken()
                . ' ' . csrf_token());
        })->withMiddleware()->withExceptions()->create();
    $app->afterBootstrapping(LoadConfiguration::class, fn(Application $app) => $app['config']->set($framework + [
        'app.key' => $appKey, 'app.env' => 'production', 'session.driver' => 'file', 'session.secure' => true,
        'cache.default' => 'file', 'logging.default' => 'null', 'authika' => $change + $settings]));
    return $app;
};
$visit = function (array &$cookies, string $method, string $path, array $server = [], array $form = [],
    array $change = []) use ($launch): Response {
    $request = Request::create("https://app.example.test$path", $method, $form, $cookies, [],
        $server + ['HTTP_ACCEPT' => '*/*']);
    $kernel = $launch($change)->make(HttpKernel::class);
    $response = $kernel->handle($request);
    $kernel->terminate($request, $response);
    foreach ($response->headers->getCookies() as $cookie) {
        $cookies[$cookie->getName()] = $cookie->getValue();
    }
    return $response;
};
$page = ['HTTP_ACCEPT' => 'text/html,*/*'];
$document = ['issuer' => $east];
foreach (['jwks_uri' => 'keys', 'userinfo_endpoint' => 'userinfo', 'authorization_endpoint' => 'authorize',
    'token_endpoint' => 'token', 'revocation_endpoint' => 'revoke', 'end_session_endpoint' => 'logout'] as $name => $path) {
    $document[$name] = "$east/$path";
}
$issuer = function (array $token = ['status' => 503]) use (&$document, $serve, $ok, $oldKeys, $east): void {
    $serve(['/east/.well-known/openid-configuration' => [$ok($document)],
    '/east/keys' => [$ok($oldKeys)], '/east/userinfo' => [$ok(['sub' => 'east-alice'])],
    '/east/token' => [isset($token['status']) ? [$token['status'], ''] : $ok($token)], '/east/revoke' => [[200, '']]]);
};
$begin = function (array &$cookies, array $change = []) use ($visit, $issuer, $answers, $back): string {
    $issuer();
    $response = $visit($cookies, 'GET', '/login', change: $change);
    expect($response->getStatusCode() === 303, 'login redirects');
    $start = new Authika\Start($response->headers->get('Location'), '');
    $issuer($answers($start));
    return '/callback?' . $back($start);
};

$user = $stranger = [];
expect($visit($user, 'GET', '/')->getStatusCode() === 401, 'guard refuses requests without a session');
$response = $visit($user, 'GET', '/', $page);
expect($response->getStatusCode() === 303 && $response->headers->get('Location') === '/login', 'guard sends browsers to login');
expect($visit($user, 'POST', '/', $page)->getStatusCode() === 419, 'forms need a token');
$return = $begin($user);
expect($visit($stranger, 'GET', $return)->getStatusCode() === 403, 'callback in another browser');
$before = $user;
$response = $visit($user, 'GET', $return);
expect($response->getStatusCode() === 303 && $response->headers->get('Location') === '/'
    && str_contains($response->headers->get('Cache-Control'), 'no-store'), 'callback signs in');
$content = $visit($user, 'GET', '/')->getContent();
expect(str_starts_with($content, 'east-alice access1 '), 'guarded route gets the person');
$token = explode(' ', $content)[2];
expect($visit($user, 'GET', $return)->getStatusCode() === 403
    && $visit($before, 'GET', $return)->getStatusCode() === 403, 'repeated callback');
expect($visit($before, 'GET', '/')->getStatusCode() === 401, 'the session gets a new ID');
expect($visit($user, 'GET', '/')->getStatusCode() === 200, 'a refused callback keeps the session');
$copy = $user;
expect($visit($user, 'GET', '/logout')->getStatusCode() === 405
    && $visit($user, 'POST', '/logout')->getStatusCode() === 419, 'sign-out needs a protected form');
expect($visit($user, 'POST', '/logout', form: ['_token' => $token])->getStatusCode() === 303, 'sign-out');
expect($visit($user, 'GET', '/')->getStatusCode() === 401 && $visit($copy, 'GET', '/')->getStatusCode() === 401,
    'sign-out ends the session for every copy');
expect(array_column(array_column($sent('/revoke'), 'form'), 'token') === ['refresh1'], 'sign-out reaches the issuer');

$user = [];
$return = $begin($user);
$issuer();
expect($visit($user, 'GET', $return)->getStatusCode() === 503, 'outage in a callback');
expect($visit($user, 'GET', $return)->getStatusCode() === 403, 'callback after an outage');

$limits = ['lifetime' => 1, 'sign_out_uri' => 'https://app.example.test/bye'];
$return = $begin($user, $limits);
$visit($user, 'GET', $return, change: $limits);
sleep(1);
expect($visit($user, 'GET', '/', change: $limits)->getStatusCode() === 401, 'sessions are limited');
$return = $begin($user);
$visit($user, 'GET', $return);
$token = explode(' ', $visit($user, 'GET', '/')->getContent())[2];
$response = $visit($user, 'POST', '/logout', form: ['_token' => $token], change: $limits);
expect(str_starts_with($response->headers->get('Location'), "$east/logout?id_token_hint="), 'sign-out at the issuer');

unset($document['end_session_endpoint']);
$app = $launch();
$app->make(HttpKernel::class)->bootstrap();
$app['cache']->store()->flush();
$user = [];
$return = $begin($user);
$visit($user, 'GET', $return);
$token = explode(' ', $visit($user, 'GET', '/')->getContent())[2];
$response = $visit($user, 'POST', '/logout', form: ['_token' => $token], change: $limits);
expect($response->headers->get('Location') === '/' && count($sent('/revoke')) === 1,
    'sign-out without an address still reaches the issuer');

$make = function (array $change = [], array $framework = []) use ($launch): WebSignIn {
    $app = $launch($change, $framework);
    $app->make(HttpKernel::class)->bootstrap();
    return $app->make(WebSignIn::class);
};
foreach (['login_path' => '//evil.example', 'home_path' => 'https://evil.example', 'logout_path' => '/\\evil',
    'lifetime' => 0] as $name => $bad) {
    rejected("Laravel $name", fn() => $make([$name => $bad]), 'Invalid sign-in options');
}
rejected('Laravel sign-out address', fn() => $make(['sign_out_uri' => 'http://app.example.test']), 'Invalid redirect URI');
rejected('sessions in cookies', fn() => $make([], ['session.driver' => 'cookie']),
    'Authika needs sessions on the server, because they hold tokens');
$app = $launch(['issuer' => null]);
$app->make(HttpKernel::class)->bootstrap();
expect(!$app['router']->getRoutes()->hasNamedRoute('authika.login'), 'without an issuer nothing is registered');

$store = new CacheStore($app['cache']->store('array'));
$store->put('key', ['state' => 'a'], 60);
expect($store->take('key') === ['state' => 'a'] && $store->take('key') === null && $store->take('other') === null,
    'pending sign-ins in the cache are used once');
$store->put('raced', ['state' => 'a'], 60);
$app['cache']->store('array')->add('authika.used.raced', true, 60);
expect($store->take('raced') === null, 'only one of two simultaneous callbacks wins');
