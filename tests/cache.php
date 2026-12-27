<?php
declare(strict_types=1);

// Included by unit.php. Uses its keys and claims without any network access.
use Authika\KeyCache;
use Authika\Login;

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
    return $answer;
};
$time = function () use (&$clock) { return $clock; };
$cache = fn(?Closure $load = null, ?Closure $save = null) => KeyCache::forTesting(
    $east, $fetch, $time, $load, $save);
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

$answer = null;
$clock += 59;
expect($outcome($keys, 'other') === 'Issuer unavailable' && $outcome($keys, 'old') === 'found',
    'outage keeps unexpired keys');
$clock += 5;
expect($outcome($keys, 'old') === 'Issuer unavailable', 'expired keys fail closed');
$before = $fetches;
expect($outcome($keys, 'old') === 'Issuer unavailable' && $fetches === $before, 'outage respects the cooldown');

foreach (['empty' => ['keys' => []], 'duplicate' => ['keys' => [$oldKeys['keys'][0], $oldKeys['keys'][0]]],
    'three' => ['keys' => [...$both['keys'], $third]], 'missing' => [],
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

rejected('foreign cache', fn() => new Login('http://127.0.0.1:8081/west', 'west-web', new KeyCache($east), $nonce),
    'Invalid transaction');
rejected('foreign issuer cache', fn() => new KeyCache('http://127.0.0.1:8081/other'), 'Invalid issuer');
rejected('empty snapshot', fn() => new Login($east, 'east-web', ['keys' => []], $nonce), 'Invalid signing key');
