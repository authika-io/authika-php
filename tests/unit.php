<?php
declare(strict_types=1);

use Authika\Login;
use Firebase\JWT\JWT;

require dirname(__DIR__) . '/vendor/autoload.php';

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
$login = fn(array $keys) => new Login($issuer, 'east-web', $keys, $nonce);
$now = time();
$claims = [
    'iss' => $issuer, 'aud' => 'east-web', 'nonce' => $nonce,
    'sub' => 'east-alice', 'iat' => $now, 'exp' => $now + 120,
];
$sign = fn(array $values) => JWT::encode($values, $old, 'RS256', 'old');
foreach ([
    'issuer' => ['iss' => 'http://127.0.0.1:8081/west'],
    'audience' => ['aud' => 'west-web'],
    'multi-audience' => ['aud' => ['east-web', 'west-web']],
    'nonce' => ['nonce' => 'other'],
    'subject' => ['sub' => ''],
    'future' => ['iat' => $now + 60],
    'expired' => ['exp' => $now - 1],
    'lifetime' => ['exp' => $now + 121],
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
rejected('issuer override', fn() => new Login('https://example.invalid', 'east-web', $oldKeys, $nonce),
    'Invalid transaction');
rejected('wrong client', fn() => new Login($issuer, 'west-web', $oldKeys, $nonce), 'Invalid transaction');
rejected('timeout', fn() => new Login($issuer, 'east-web', $oldKeys, $nonce, 0), 'Invalid transaction');
rejected('ambiguous key set', fn() => $login(['keys' => array_merge($oldKeys['keys'], $oldKeys['keys'])]),
    'Invalid signing key');

require __DIR__ . '/cache.php';
require __DIR__ . '/http.php';
require __DIR__ . '/symfony.php';

// Disable networking for this test process. A fresh key must reach UserInfo and fail closed.
stream_wrapper_unregister('http');
rejected('rotated key during outage', fn() => $login($newKeys)->verify(
    JWT::encode($claims, $new, 'RS256', 'new'), 'fixture'), 'UserInfo rejected or unavailable');
