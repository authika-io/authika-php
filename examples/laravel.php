<?php
declare(strict_types=1);

// Example application in one file. It needs AUTHIKA_ISSUER and AUTHIKA_CLIENT:
//     php -S 127.0.0.1:9000 examples/laravel.php
// A normal application only sets the values below in its environment.
use Authika\Identity;
use Authika\Laravel\AuthikaServiceProvider;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Bootstrap\LoadConfiguration;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

require dirname(__DIR__) . '/vendor/autoload.php';

// Sessions with tokens stay in this private directory until the next start of the server.
$root = sys_get_temp_dir() . '/authika-laravel-example-' . getmypid();
foreach (['bootstrap/cache', 'config', 'storage/framework/sessions', 'storage/framework/cache/data',
    'storage/framework/views', 'storage/logs'] as $path) {
    is_dir("$root/$path") || mkdir("$root/$path", 0700, true);
}
$key = "$root/key";
is_file($key) || file_put_contents($key, random_bytes(32));

$app = Application::configure($root)
    ->withProviders([AuthikaServiceProvider::class], false)
    ->withRouting(using: function (): void {
        Route::middleware(['web', 'authika'])->get('/', function (Request $request): string {
            $person = $request->attributes->get(Identity::class);
            return 'Signed in as ' . e($person->subject) . ' at ' . e($person->issuer)
                . '<form method="post" action="/logout"><input type="hidden" name="_token" value="' . csrf_token()
                . '"><button>Sign out</button></form>';
        });
    })
    ->withMiddleware()->withExceptions()->create();
$app->afterBootstrapping(LoadConfiguration::class, fn(Application $app) => $app['config']->set([
    'app.key' => file_get_contents($key), 'app.env' => 'production', 'app.debug' => false,
    'session.driver' => 'file', 'cache.default' => 'file', 'logging.default' => 'null',
    'authika.issuer' => getenv('AUTHIKA_ISSUER'), 'authika.audience' => getenv('AUTHIKA_CLIENT'),
    'authika.redirect_uri' => 'http://127.0.0.1:9000/callback',
]));
$app->handleRequest(Request::capture());
