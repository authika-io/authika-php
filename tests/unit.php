<?php
declare(strict_types=1);

use Authika\Client;
use Authika\Identity;
use Firebase\JWT\JWT;

require dirname(__DIR__) . '/vendor/autoload.php';

// Sessions cannot start after the first output.
session_start(['use_cookies' => 0, 'cache_limiter' => '']);

function signingKey(string $kid): array
{
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
    $rsa = openssl_pkey_get_details($key)['rsa'];
    return [$key, ['keys' => [[
        'kty' => 'RSA', 'alg' => 'RS256', 'kid' => $kid,
        'n' => JWT::urlsafeB64Encode($rsa['n']), 'e' => JWT::urlsafeB64Encode($rsa['e']),
    ]]]];
}

function rejected(string $name, callable $attempt, string $reason = 'Login rejected'): void
{
    try {
        $attempt();
    } catch (RuntimeException|InvalidArgumentException $error) {
        if ($error->getMessage() === $reason && $error->getPrevious() === null) {
            echo "PASS $name\n";
            return;
        }
    }
    throw new LogicException("Unexpected result for $name");
}

[$old, $oldKeys] = signingKey('old');
[$new, $newKeys] = signingKey('new');
$issuer = 'http://127.0.0.1:8081/east';
$nonce = 'synthetic-only';
$login = fn(array $keys) => Client::demo($issuer, 'east-web', 3.0, $keys)->login($nonce);
$alice = new Identity($issuer, 'east-alice');
$now = time();
$claims = [
    'iss' => $issuer, 'aud' => 'east-web', 'nonce' => $nonce,
    'sub' => 'east-alice', 'iat' => $now, 'exp' => $now + 300,
];
$sign = fn(array $values) => JWT::encode($values, $old, 'RS256', 'old');
foreach ([
    'issuer' => ['iss' => 'http://127.0.0.1:8081/west'],
    'audience' => ['aud' => 'west-web'],
    'multi-audience' => ['aud' => ['east-web', 'west-web']],
    'nonce' => ['nonce' => 'other'],
    'subject' => ['sub' => ''],
    'future' => ['iat' => $now + 90], 'not yet valid' => ['nbf' => $now + 90],
    'expired' => ['exp' => $now - 1],
    'lifetime' => ['exp' => $now + 330],
    'time type' => ['exp' => (string) ($now + 120)],
] as $name => $override) {
    $id = $sign($override + $claims);
    rejected($name, fn() => $login($oldKeys)->verify($id, 'fixture'));
}
$valid = $sign($claims);
$pending = $login($oldKeys);
rejected('malformed token', fn() => $pending->verify('synthetic-only', 'fixture'));
rejected('failed login consumed', fn() => $pending->verify($valid, 'fixture'));
rejected('retired key', fn() => $login($newKeys)->verify($valid, 'fixture'));
rejected('wrong signature', fn() => $login($newKeys)->verify(
    JWT::encode($claims, $old, 'RS256', 'new'), 'fixture'));
rejected('wrong kid', fn() => $login($newKeys)->verify(
    JWT::encode($claims, $new, 'RS256', 'old'), 'fixture'));
rejected('bearer injection', fn() => $login($oldKeys)->verify($valid, "fixture\r\nX: value"));
rejected('issuer override', fn() => Client::demo('https://example.invalid', 'east-web'), 'Invalid issuer');
rejected('wrong client', fn() => Client::demo($issuer, 'west-web'), 'Invalid issuer');
rejected('empty nonce', fn() => Client::demo($issuer, 'east-web')->login(''), 'Invalid nonce');
rejected('empty audience', fn() => new Client($issuer, ''), 'Invalid audience');
foreach ([0.0, 10.1, NAN] as $timeout) {
    rejected("timeout $timeout", fn() => new Client($issuer, 'web', $timeout), 'Invalid timeout');
}
foreach (['http://login.example.test', 'http://localhost:80', 'http://127.0.0.1.example.test',
    'https://login.example.test/', 'https://u@login.example.test', 'https://login.example.test/a?b',
    'https://login.example.test/../a', "https://login.example.test\n", 'ftp://a', ''] as $bad) {
    rejected('issuer ' . trim($bad), fn() => new Client($bad, 'web'), 'Invalid issuer');
}
foreach (['https://login.example.test', 'https://login.example.test:8443/realms/demo',
    'http://127.0.0.1:8080/realms/demo', 'http://[::1]:8080'] as $good) {
    new Client($good, 'web');
}
foreach (['ambiguous' => [...$oldKeys['keys'], ...$oldKeys['keys']], 'empty' => []] as $name => $set) {
    rejected("$name key set", fn() => $login(['keys' => $set]), 'Invalid signing key');
}

require __DIR__ . '/cache.php';
require __DIR__ . '/http.php';
require __DIR__ . '/symfony.php';
require __DIR__ . '/flow.php';
require __DIR__ . '/laravel.php';
require __DIR__ . '/machine.php';
