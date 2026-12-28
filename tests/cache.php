<?php
declare(strict_types=1);

// Included by unit.php. Uses its keys and claims without any network access.
use Authika\IssuerUnavailable;
use Authika\KeyCache;

function expect(bool $condition, string $name): void
{
    if (!$condition) {
        throw new LogicException("Unexpected result for $name");
    }
    echo "PASS $name\n";
}

$third = signingKey('third')[1]['keys'][0];
$east = 'http://127.0.0.1:8081/east';
$both = ['keys' => [$newKeys['keys'][0], $oldKeys['keys'][0]]];
$clock = 1000;
$fetches = 0;
$answer = $oldKeys;
$state = null;
$fetch = function (string $url) use (&$answer, &$fetches, $east): ?array {
    expect($url === $east . '/keys', 'key lookup stays on the configured issuer');
    $fetches++;
    return $answer === false ? throw new IssuerUnavailable() : $answer;
};
$time = function () use (&$clock) { return $clock; };
$fixed = ['keys' => $east . '/keys', 'userinfo' => $east . '/userinfo'];
$cache = fn(?Closure $load = null, ?Closure $save = null) => new KeyCache($east, $fixed, $load, $save, $fetch, $time);
$outcome = function (KeyCache $keys, string $kid) {
    try {
        return $keys->find($kid) !== null ? 'found' : 'unknown';
    } catch (RuntimeException $error) {
        return $error->getMessage();
    }
};

$keys = $cache();
expect($outcome($keys, 'old') === 'found', 'cache loads keys');
$answer = $both;
expect($outcome($keys, 'new') === 'unknown' && $fetches === 1, 'cooldown bounds unknown keys');
$clock += 5;
expect($outcome($keys, 'new') === 'found' && $outcome($keys, 'old') === 'found' && $fetches === 2,
    'rollover refreshes once and keeps both keys');

$answer = false;
$clock += 59;
expect($outcome($keys, 'other') === 'Issuer unavailable' && $outcome($keys, 'old') === 'found',
    'outage keeps unexpired keys');
$clock += 5;
expect($outcome($keys, 'old') === 'Issuer unavailable', 'expired keys fail closed');
$before = $fetches;
expect($outcome($keys, 'old') === 'Issuer unavailable' && $fetches === $before, 'outage respects the cooldown');

foreach (['empty' => ['keys' => []], 'duplicate' => ['keys' => [$oldKeys['keys'][0], $oldKeys['keys'][0]]],
    'four' => ['keys' => [...$both['keys'], $third, ['kid' => 'fourth'] + $third]], 'missing' => [],
    'unreadable' => null,
    'private' => ['keys' => [['d' => 'private'] + $oldKeys['keys'][0]]]] as $name => $set) {
    $answer = $oldKeys;
    $keys = $cache();
    $outcome($keys, 'old');
    $answer = $set;
    $clock += 5;
    expect($outcome($keys, 'new') === 'unknown' && $outcome($keys, 'old') === 'unknown',
        "$name key set clears the cache");
}

// A shared store carries the cache and its cooldown between PHP requests.
$answer = $oldKeys;
$load = function () use (&$state) { return $state; };
$save = function (array $value) use (&$state) { $state = json_decode(json_encode($value), true); };
$fetches = 0;
expect($outcome($cache($load, $save), 'old') === 'found' && $outcome($cache($load, $save), 'old') === 'found'
    && $outcome($cache($load, $save), 'new') === 'unknown' && $fetches === 1, 'store shares keys and cooldown');
foreach ([['until' => $clock + 9999] + $state, ['issuer' => 'http://127.0.0.1:8081/west'] + $state, ['x' => 1],
    ['jwks' => 'x'] + $state] as $bad) {
    $state = $bad;
    $fetches = 0;
    expect($outcome($cache($load, $save), 'old') === 'found' && $fetches === 1, 'unusable stored state is replaced');
}
$fetches = 0;
expect($outcome($cache(fn() => throw new Exception('synthetic'), fn() => throw new Exception('synthetic')), 'old')
    === 'found' && $fetches === 1, 'store failure falls back to a lookup');

foreach (['alg' => [['alg' => 'RS512'], false], 'null alg' => [['alg' => null], false], 'use' => [['use' => 'enc'], false],
    'signing' => [['key_ops' => ['sign']], false], 'factor' => [['p' => 'AQAB'], false], 'exponent' => [['e' => 'Aw'], false],
    'short' => [['n' => 'AAAA'], false], 'leading zeros' => [['n' => str_repeat('A', 342)], false],
    'unknown fields' => [['key_ops' => ['verify'], 'x5t' => 'abc'], true]] as $name => [$change, $accepted]) {
    expect((KeyCache::import(['keys' => [$change + $oldKeys['keys'][0]]]) !== null) === $accepted, "key with $name");
}

// A configured issuer is asked for its endpoints once.
$realm = 'https://login.example.test/realms/demo';
$metadata = ['issuer' => $realm, 'jwks_uri' => "$realm/keys", 'userinfo_endpoint' => "$realm/userinfo"];
foreach (['valid' => $metadata, 'other issuer' => ['issuer' => $realm . '2'] + $metadata,
    'other host' => ['jwks_uri' => 'https://other.example.test/keys'] + $metadata,
    'other realm' => ['jwks_uri' => "$realm/../other/keys"] + $metadata,
    'sibling realm' => ['userinfo_endpoint' => $realm . '2/userinfo'] + $metadata,
    'missing endpoint' => ['userinfo_endpoint' => null] + $metadata, 'unreadable' => null] as $name => $document) {
    $urls = [];
    $state = null;
    $discover = function (string $url) use (&$urls, &$document, $realm, $oldKeys) {
        $urls[] = substr($url, strlen($realm));
        return str_ends_with($url, 'openid-configuration') ? $document : $oldKeys;
    };
    $configured = fn() => new KeyCache($realm, null, $load, $save, $discover, $time);
    $first = $outcome($configured(), 'old');
    if ($name === 'valid') {
        expect($first === 'found' && $configured()->locate('userinfo') === "$realm/userinfo"
            && $urls === ['/.well-known/openid-configuration', '/keys'], 'endpoints are found once and stored');
        $state['endpoints']['keys'] = 'https://other.example.test/keys';
        expect($outcome($configured(), 'old') === 'found' && count($urls) === 4, 'stored foreign endpoints are refused');
        continue;
    }
    try {
        $configured()->locate('userinfo');
        $second = 'found';
    } catch (IssuerUnavailable) {
        $second = 'unavailable';
    }
    expect($first === 'Issuer unavailable' && $second === 'unavailable' && count($urls) === 1, "discovery with $name");
    $document = $metadata;
    $clock += 5;
    expect($outcome($configured(), 'old') === 'found', "discovery recovers from $name");
}
