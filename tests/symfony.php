<?php
declare(strict_types=1);

// Included by unit.php after http.php. Boots a real kernel against the fixture servers.
use Authika\Admin;
use Authika\AdminException;
use Authika\Symfony\AuthikaBundle;
use Authika\Client;
use Authika\Symfony\SignIn;
use Authika\Symfony\SignInUnavailable;
use Firebase\JWT\JWT;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Security\Core\Exception\AuthenticationException;

final class FixtureServices
{
    public function __construct(public readonly SignIn $signIn, public readonly Client $client, public readonly ?Admin $admin = null) {}
}

final class FixtureKernel extends Kernel
{
    public function __construct(private readonly string $root, private readonly array $config)
    {
        parent::__construct('e' . substr(hash('sha256', serialize($config)), 0, 16), false);
    }

    public function registerBundles(): iterable
    {
        return [new FrameworkBundle(), new AuthikaBundle()];
    }

    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        $loader->load(function (ContainerBuilder $container): void {
            $container->loadFromExtension('framework', ['secret' => 'fixture', 'http_method_override' => false,
                'handle_all_throwables' => true, 'php_errors' => ['log' => false]]);
            $container->loadFromExtension('authika', $this->config);
            $container->register(FixtureServices::class, FixtureServices::class)->setAutowired(true)->setPublic(true);
        });
    }

    public function getProjectDir(): string
    {
        return $this->root;
    }
}

$root = sys_get_temp_dir() . '/authika-symfony-' . bin2hex(random_bytes(8));
mkdir($root, 0700);
register_shutdown_function(fn() => (new Filesystem())->remove($root));
$boot = function (array $config) use ($root): FixtureServices {
    // Every call stands for a new PHP request. Only the framework cache is shared.
    $kernel = new FixtureKernel($root, $config);
    $kernel->boot();
    return $kernel->getContainer()->get(FixtureServices::class);
};
$session = fn() => new Session(new MockArraySessionStorage());
$signed = fn(string $nonce, $key, string $kid, array $changes = []) => [
    'id_token' => JWT::encode($changes + ['nonce' => $nonce, 'iat' => time(), 'exp' => time() + 120] + $claims,
        $key, 'RS256', $kid),
    'access_token' => 'fixture',
];
$failed = function (string $name, callable $attempt): void {
    try {
        $attempt();
    } catch (AuthenticationException $error) {
        expect($error->getMessage() === 'Sign-in failed' && $error->getPrevious() === null, $name);
        return;
    }
    throw new LogicException("Unexpected result for $name");
};
$eastConfig = ['realm' => 'east'];
$userinfo = [[200, '{"sub":"east-alice"}']];
$keysRead = fn() => count(array_filter($requests(), fn($r) => $r['url'] === $east . '/keys'));

$serve(['/east/keys' => [[200, json_encode($oldKeys)]], '/east/userinfo' => $userinfo]);
$browser = $session();
$first = $boot($eastConfig)->signIn->start($browser);
expect(strlen($first) >= 32 && $first !== $boot($eastConfig)->signIn->start($session()), 'symfony nonces are fresh');
$tokens = $signed($first, $old, 'old');
expect($boot($eastConfig)->signIn->finish($browser, $tokens) == $alice, 'symfony sign-in');
$failed('symfony replay', fn() => $boot($eastConfig)->signIn->finish($browser, $tokens));
$failed('symfony without a pending sign-in', fn() => $boot($eastConfig)->signIn->finish($session(), $tokens));

$attempt = function (callable $make) use ($boot, $session, $eastConfig) {
    $browser = $session();
    $nonce = $boot($eastConfig)->signIn->start($browser);
    return $boot($eastConfig)->signIn->finish($browser, $make($nonce));
};
foreach (['issuer' => ['iss' => 'http://127.0.0.1:8081/west'], 'audience' => ['aud' => 'west-web'],
    'nonce' => ['nonce' => 'other'], 'expired' => ['exp' => time() - 1]] as $name => $changes) {
    $failed("symfony $name", fn() => $attempt(fn($nonce) => $signed($nonce, $old, 'old', $changes)));
}
foreach (['missing' => [], 'array' => ['id_token' => ['x'], 'access_token' => ['x']],
    'null' => ['id_token' => null, 'access_token' => null]] as $name => $bad) {
    $failed("symfony $name tokens", fn() => $attempt(fn() => $bad));
}
$browser = $session();
$nonce2 = $boot($eastConfig)->signIn->start($browser);
$failed('symfony malformed callback', fn() => $boot($eastConfig)->signIn->finish($browser, []));
$failed('symfony failure consumes the sign-in',
    fn() => $boot($eastConfig)->signIn->finish($browser, $signed($nonce2, $old, 'old')));
expect($keysRead() === 1, 'symfony requests share one key lookup');

// Rotation and outage through the shared framework cache.
$serve(['/east/keys' => [[200, json_encode($both)]], '/east/userinfo' => $userinfo]);
$failed('symfony cooldown', fn() => $attempt(fn($nonce) => $signed($nonce, $new, 'new')));
sleep(5);
expect($attempt(fn($nonce) => $signed($nonce, $new, 'new')) == $alice
    && $attempt(fn($nonce) => $signed($nonce, $old, 'old')) == $alice, 'symfony key rotation');
$serve(['/east/keys' => [[503, '']], '/east/userinfo' => $userinfo]);
expect($attempt(fn($nonce) => $signed($nonce, $old, 'old')) == $alice, 'symfony keeps keys in an outage');
$serve(['/east/keys' => [[503, '']], '/east/userinfo' => [[503, '']]]);
try {
    $attempt(fn($nonce) => $signed($nonce, $old, 'old'));
    throw new LogicException('Unexpected sign-in');
} catch (SignInUnavailable $error) {
    expect($error->getMessage() === 'Sign-in unavailable' && $error->getPrevious() === null, 'symfony outage');
}
$serve(['/east/userinfo' => $userinfo]);
expect($boot($eastConfig)->client->userInfo('fixture') == $alice, 'symfony session check');

// A configured issuer, here on a loopback path of the fixture server.
$realm = 'http://127.0.0.1:8081/realms/demo';
$serve(['/realms/demo/.well-known/openid-configuration' => [[200, json_encode(['issuer' => $realm,
    'jwks_uri' => "$realm/keys", 'userinfo_endpoint' => "$realm/userinfo"])]],
    '/realms/demo/keys' => [[200, json_encode($oldKeys)]], '/realms/demo/userinfo' => $userinfo]);
$configured = ['issuer' => $realm, 'audience' => 'web'];
for ($round = 0; $round < 2; $round++) {
    $browser = $session();
    $tokens = $signed($boot($configured)->signIn->start($browser), $old, 'old', ['iss' => $realm, 'aud' => 'web']);
    expect($boot($configured)->signIn->finish($browser, $tokens)->issuer === $realm, 'symfony configured issuer');
}
expect(count($requests()) === 4, 'symfony requests share the endpoints');

// Realm isolation: the other realm has its own keys and refuses these tokens.
$serve(['/west/keys' => [[200, json_encode($oldKeys)]], '/west/userinfo' => $userinfo]);
$browser = $session();
$west = $boot(['realm' => 'west'])->signIn;
$tokens = $signed($west->start($browser), $old, 'old');
$failed('symfony foreign realm token', fn() => $west->finish($browser, $tokens));
$browser = $session();
$tokens = $signed($boot($eastConfig)->signIn->start($browser), $old, 'old');
$failed('symfony foreign realm sign-in', fn() => $west->finish($browser, $tokens));

// Admin client from an environment credential.
expect($boot($eastConfig)->admin === null, 'symfony has no admin client by default');
$adminConfig = ['realm' => 'east', 'admin_credential' => '%env(AUTHIKA_TEST_CREDENTIAL)%'];
$_ENV['AUTHIKA_TEST_CREDENTIAL'] = $credential;
$serve([[200, json_encode(['label' => 'demo', 'enabled' => true, 'version' => $revision])]]);
expect($boot($adminConfig)->admin->users->read('alice')->label === 'demo', 'symfony admin client');
expect($requests()[0]['form']['realm'] === 'east' && $requests()[0]['form']['credential'] === $credential,
    'symfony admin client stays in its realm');
$serve([[403, '']]);
rejected('symfony admin denial', fn() => $boot($adminConfig)->admin->users->read('alice'),
    (new AdminException('denied'))->getMessage());
$serve([[200, '{}']]);
foreach (['west-admin:' . $secret, 'platform:' . $secret] as $foreign) {
    $_ENV['AUTHIKA_TEST_CREDENTIAL'] = $foreign;
    rejected('symfony foreign credential', fn() => $boot($adminConfig), (new AdminException('invalid'))->getMessage());
}
expect($requests() === [], 'symfony refuses foreign credentials locally');

$_ENV['AUTHIKA_TEST_NAME'] = 'east-admin';
foreach (['literal credential' => ['realm' => 'east', 'admin_credential' => $credential],
    'partly literal credential' => ['realm' => 'east', 'admin_credential' => '%env(AUTHIKA_TEST_NAME)%:' . $secret],
    'unknown realm' => ['realm' => 'other'], 'missing realm' => [], 'issuer without audience' => ['issuer' => $east],
    'realm and issuer' => ['realm' => 'east', 'issuer' => $east, 'audience' => 'web'],
    'administration of a configured issuer' => $configured + ['admin_credential' => '%env(AUTHIKA_TEST_CREDENTIAL)%'],
    'timeout' => ['realm' => 'east', 'timeout' => 11]]
    as $name => $config) {
    try {
        $boot($config);
        $message = null;
    } catch (Throwable $error) {
        $message = (string) $error;
    }
    expect($message !== null && !str_contains($message, $secret), "symfony refuses $name");
}
$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
$leaks = array_filter(iterator_to_array($files), fn($file) => str_contains(file_get_contents((string) $file), $secret));
expect($leaks === [], 'symfony writes no credential to disk');
