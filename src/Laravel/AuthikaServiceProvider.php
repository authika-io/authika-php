<?php
declare(strict_types=1);

namespace Authika\Laravel;

use Authika\Client;
use Authika\SignIn;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use InvalidArgumentException;

/** Registers the client, the routes and the middleware "authika" once an issuer is configured. */
final class AuthikaServiceProvider extends ServiceProvider
{
    private const CONFIG = __DIR__ . '/../../config/authika.php';

    public function register(): void
    {
        $this->mergeConfigFrom(self::CONFIG, 'authika');
        $this->app->singleton(Client::class, static function (Application $app): Client {
            $config = $app['config']['authika'];
            $cache = $app['cache']->store($config['cache']);
            $name = 'authika.keys.' . hash('sha256', $config['issuer']);
            // Requests share public keys, so that they do not look them up again.
            return new Client($config['issuer'], (string) $config['audience'], (float) $config['timeout'],
                load: static fn(): ?array => $cache->get($name),
                save: static fn(array $state): bool => $cache->put($name, $state, 120));
        });
        $this->app->singleton(SignIn::class, static function (Application $app): SignIn {
            $config = $app['config']['authika'];
            return $app->make(Client::class)->signIn((string) $config['redirect_uri'],
                new CacheStore($app['cache']->store($config['cache'])), $config['client_secret'], $config['scope']);
        });
        $this->app->singleton(WebSignIn::class, static function (Application $app): WebSignIn {
            if ($app['config']['session.driver'] === 'cookie') {
                throw new InvalidArgumentException(
                    'Authika needs sessions on the server, because they hold tokens');
            }
            return new WebSignIn($app->make(SignIn::class), $app['config']['authika']);
        });
    }

    public function boot(): void
    {
        $this->publishes([self::CONFIG => $this->app->configPath('authika.php')], 'authika-config');
        $config = $this->app['config']['authika'];
        if ($config['issuer'] === null) {
            return;
        }
        $this->app['router']->aliasMiddleware('authika', WebSignIn::class);
        if ($this->app->routesAreCached()) {
            return;
        }
        Route::middleware('web')->controller(WebSignIn::class)->group(static function () use ($config): void {
            Route::get($config['login_path'], 'login')->name('authika.login');
            Route::get(parse_url((string) $config['redirect_uri'], PHP_URL_PATH) ?: '/', 'callback')
                ->name('authika.callback');
            Route::post($config['logout_path'], 'logout')->name('authika.logout');
        });
    }
}
