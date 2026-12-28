<?php
declare(strict_types=1);

// Included by unit.php. Exercises the real transport against local fixture servers.
use Authika\Admin;
use Authika\AdminContract;
use Authika\AdminException;
use Authika\AdminRecord;
use Authika\Client;
use Authika\Http;
use Firebase\JWT\JWT;

$directory = sys_get_temp_dir() . '/authika-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
$servers = [];
register_shutdown_function(function () use (&$servers, $directory) {
    array_map('proc_terminate', $servers);
    array_map('unlink', glob($directory . '/*'));
    rmdir($directory);
});
foreach ([8081, 8082] as $port) {
    if (@fsockopen('127.0.0.1', $port)) {
        throw new LogicException("Port $port must be free");
    }
    $servers[] = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", __DIR__ . '/server.php'],
        [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, null,
        ['AUTHIKA_FIXTURE' => $directory]);
    for ($try = 0; @file_get_contents("http://127.0.0.1:$port/ready") === false; $try++) {
        if ($try === 100) {
            throw new LogicException('Fixture server unavailable');
        }
        usleep(50000);
    }
}
$serve = function (array $replies) use ($directory) {
    @unlink($directory . '/requests.json');
    file_put_contents($directory . '/replies.json', json_encode($replies));
};
$requests = fn(): array => is_file($directory . '/requests.json')
    ? json_decode(file_get_contents($directory . '/requests.json'), true) : [];

// A login started before a rotation resolves the new key during its callback.
$client = Client::demo($east, 'east-web');
$pending = $client->login($nonce);
$serve(['/east/keys' => [[200, json_encode($both)]], '/east/userinfo' => [[200, '{"sub":"east-alice"}']]]);
expect($pending->verify(JWT::encode($claims, $new, 'RS256', 'new'), 'fixture') == $alice, 'rotated login');
expect($client->login($nonce)->verify($valid, 'fixture') == $alice, 'retiring key login');
expect(array_map(fn($r) => [$r['url'], $r['authorization']], $requests()) === [
    [$east . '/keys', null], [$east . '/userinfo', 'Bearer fixture'], [$east . '/userinfo', 'Bearer fixture'],
], 'one key lookup without credentials');
foreach (['foreign subject' => [200, '{"sub":"west-alice"}', false], 'missing subject' => [200, '{}', false],
    'unreadable answer' => [200, '<html>', false], 'large answer' => [200, str_repeat(' ', 16385), false],
    'denial' => [401, '', false], 'refusal' => [403, '', false], 'redirect' => [302, '{"sub":"east-alice"}', true],
    'missing route' => [404, '', true], 'throttling' => [429, '', true], 'outage' => [503, '', true]]
    as $name => [$status, $body, $outage]) {
    $serve([[$status, $body]]);
    rejected("userinfo $name", fn() => $login($oldKeys)->verify($valid, 'fixture'),
        $outage ? 'Issuer unavailable' : 'Login rejected');
    expect(count($requests()) === 1, "$name is not followed or repeated");
}
$serve([[200, '{"sub":"east-alice","name":"Alice"}']]);
expect($client->userInfo('fixture') == $alice, 'session check');
rejected('session check input', fn() => $client->userInfo("fixture\n"));
rejected('unreachable issuer', fn() => (new Client('http://127.0.0.1:1/realms/demo', 'web'))->userInfo('fixture'),
    'Issuer unavailable');
ob_start();
var_dump($client->login('private-nonce'));
expect(!str_contains(ob_get_clean(), 'private-nonce'), 'nonce is hidden from dumps');
// The server sends one byte every 50 milliseconds.
$serve([[-1, str_repeat(' ', 40)]]);
$start = microtime(true);
expect(Http::send($east . '/userinfo', 0.3, 16384) === null && microtime(true) - $start < 0.8,
    'the limit covers the whole request');

$secret = str_repeat('s', 43);
$credential = 'east-admin:' . $secret;
$revision = '00000000-0000-4000-8000-000000000001';
$record = ['label' => 'demo', 'enabled' => true, 'version' => $revision];
$typed = new AdminRecord('alice', 'demo', true, $revision);
$ok = fn(mixed $value) => [200, json_encode($value)];
$admin = fn(string $realm = 'east', string $value = '', float $timeout = 2.0) =>
    new Admin($realm, $value === '' ? $credential : $value, $timeout, 0);
$fails = function (string $name, string $code, callable $attempt) use ($secret) {
    try {
        $attempt();
    } catch (AdminException $error) {
        expect($error->reason === $code && $error->getPrevious() === null
            && !str_contains((string) $error, $secret), "$name is $code");
        return;
    }
    throw new LogicException("Unexpected success for $name");
};

$serve([$ok($record + ['note' => 'ignored']), $ok($record), $ok($record), $ok($record), $ok($record), $ok(null)]);
$users = $admin()->users;
expect($users->read('alice') == $typed, 'record fields are selected');
$users->create('alice', 'demo');
$users->update('alice', 'demo', $revision);
$users->disable('alice', $revision);
$users->enable('alice', $revision);
$users->delete('alice', $revision);
$base = ['credential' => $credential, 'realm' => 'east', 'kind' => 'user'];
expect(array_column($requests(), 'form') == [
    $base + ['operation' => 'read', 'id' => 'alice'],
    $base + ['operation' => 'create', 'id' => 'alice', 'label' => 'demo'],
    $base + ['operation' => 'update', 'id' => 'alice', 'label' => 'demo', 'version' => $revision],
    $base + ['operation' => 'disable', 'id' => 'alice', 'version' => $revision],
    $base + ['operation' => 'enable', 'id' => 'alice', 'version' => $revision],
    $base + ['operation' => 'delete', 'id' => 'alice', 'version' => $revision],
], 'operations carry the configured scope');
expect(array_unique(array_column($requests(), 'url')) === [AdminContract::ENDPOINT]
    && array_unique(array_column($requests(), 'method')) === ['POST'], 'admin endpoint is fixed');

$entry = fn(string $id) => ['id' => $id] + $record;
$serve([$ok(['items' => [$entry('a'), $entry('b')], 'next' => 'b']), $ok(['items' => [$entry('c')], 'next' => null])]);
$ids = [];
foreach ($admin()->clients->all(2) as $item) {
    $ids[] = $item->id;
}
expect($ids === ['a', 'b', 'c'] && ($requests()[1]['form']['cursor'] ?? null) === 'b'
    && $requests()[1]['form']['kind'] === 'client', 'pages are followed in order');
foreach ([['items' => [$entry('b'), $entry('a')], 'next' => null], ['items' => [$entry('a')], 'next' => 'z'],
    ['items' => [], 'next' => 'a'], ['items' => []], ['items' => [['id' => 'a']], 'next' => null],
    ['items' => [$entry('a'), $entry('b'), $entry('c')], 'next' => null], null] as $index => $page) {
    $serve([$ok($page)]);
    $fails("page $index", 'invalid_response', fn() => $users->list(2));
}
$serve([[200, str_repeat(' ', 65537)]]);
$fails('large answer', 'invalid_response', fn() => $users->list());
$serve([$ok(['items' => [$entry('a')], 'next' => 'a'])]);
$fails('stalled cursor', 'invalid_response', fn() => $users->list(2, 'a'));

foreach (AdminContract::ERRORS + [302 => 'invalid_response'] as $status => $code) {
    if ($code !== 'unavailable') {
        $serve([[$status, $secret]]);
        $fails("status $status", $code, fn() => $users->read('alice'));
        expect(count($requests()) === 1, "status $status is not retried");
    }
}
$serve([[503, $secret], [503, $secret], $ok($record)]);
expect($users->read('alice') == $typed && count($requests()) === 3, 'reads recover');
$serve([[503, $secret]]);
$fails('read outage', 'unavailable', fn() => $users->list());
expect(count($requests()) === 3, 'reads are bounded');
$serve([[503, $secret]]);
$fails('write outage', 'unavailable', fn() => $users->create('alice', 'demo'));
expect(count($requests()) === 1, 'writes are sent once');
$serve([[0, 'null']]);
$fails('write timeout', 'unavailable', fn() => $admin(timeout: 0.1)->users->create('alice', 'demo'));

$serve([$ok($record)]);
foreach (['foreign' => ['east', "west-admin:$secret"], 'platform' => ['east', "platform:$secret"],
    'bare' => ['east', $secret], 'newline' => ['east', "$credential\n"], 'realm' => ['East', $credential],
    'other realm' => ['west', $credential]] as $name => $arguments) {
    $fails("$name credential", 'invalid', fn() => $admin(...$arguments));
}
foreach ([fn() => $users->read('../east'), fn() => $users->create('alice', 'Not'), fn() => $users->read("alice\n"),
    fn() => $users->delete('alice', 'stale'), fn() => $users->list(101), fn() => $users->list(0),
    fn() => $users->list(1, ''), fn() => $admin(timeout: 0)] as $index => $attempt) {
    $fails("input $index", 'invalid', $attempt);
}
sleep(1); // Let the abandoned request finish before checking the log.
expect(array_filter($requests(), fn($r) => $r['form']['operation'] !== 'create') === [], 'invalid input stays local');
ob_start();
var_dump($admin(), $users);
print_r($admin());
expect(!str_contains(ob_get_clean(), $secret), 'credential is hidden from dumps');
rejected('serialization', fn() => serialize($admin()), 'Admin cannot be serialized');
