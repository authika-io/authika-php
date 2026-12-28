<?php
declare(strict_types=1);

// Included by unit.php after http.php. Runs machine clients against the local fixture server.
use Authika\Client;
use Authika\Inspection;
use Authika\ServiceTokens;

$now = 1000;
$stored = null;
$cache = [];
$document = ['issuer' => $east, 'jwks_uri' => "$east/keys", 'userinfo_endpoint' => "$east/userinfo",
    'token_endpoint' => "$east/token", 'introspection_endpoint' => "$east/introspect"];
$connect = function (string $audience) use ($east, $document, $serve, $ok): Client {
    // Read the endpoints first, so that the later replies answer only the checked requests.
    $serve(['/east/.well-known/openid-configuration' => [$ok($document)], '/east/userinfo' => [[401, '']]]);
    $client = new Client($east, $audience);
    rejected('machine setup', fn() => $client->userInfo('fixture'));
    return $client;
};
$service = $connect('service');
$clock = function () use (&$now) { return $now; };
$source = fn(?Closure $load = null, ?Closure $save = null) => new ServiceTokens($service, $secret, 'demo.read',
    $load, $save, $clock);
$grant = fn(string $token, array $change = []) => $ok(array_filter($change + ['token_type' => 'Bearer',
    'access_token' => $token, 'expires_in' => 120, 'scope' => 'demo.read'], fn($value) => $value !== null));

$serve([$grant('token1'), $grant('token2'), $grant('token3', ['expires_in' => 10]), $grant('token4')]);
$tokens = $source();
expect($tokens->get() === 'token1' && $tokens->get() === 'token1', 'service token is reused');
expect($requests()[0]['form'] === ['grant_type' => 'client_credentials', 'scope' => 'demo.read']
    && $requests()[0]['authorization'] === 'Basic ' . base64_encode("service:$secret"), 'service token request');
foreach ([[89, 'token1'], [1, 'token2'], [90, 'token3'], [4, 'token3'], [1, 'token4']] as [$step, $token]) {
    $now += $step;
    expect($tokens->get() === $token, "renewal to $token");
}
$other = $connect('a+b:c d');
$serve([$grant('token1')]);
$other->serviceTokens($secret, 'demo.read')->get();
expect($requests()[0]['authorization'] === 'Basic ' . base64_encode("a%2Bb%3Ac+d:$secret"), 'client ID is form-encoded');
ob_start();
var_dump($tokens);
expect(!str_contains($dump = ob_get_clean(), $secret) && !str_contains($dump, 'token4'), 'service token is hidden from dumps');

$load = function () use (&$stored) { return $stored; };
$save = function (array $state) use (&$stored) { $stored = $state; };
$serve([$grant('token1'), [503, ''], [503, ''], [401, ''], $grant('token2')]);
expect($source($load, $save)->get() === 'token1' && $source($load, $save)->get() === 'token1', 'shared service token');
$now += 90;
expect($source($load, $save)->get() === 'token1' && $source($load, $save)->get() === 'token1'
    && count($requests()) === 2, 'an outage keeps an unexpired token');
$now += 30;
foreach (['Issuer unavailable', 'Login rejected'] as $index => $reason) {
    rejected("failed renewal $index", fn() => $source($load, $save)->get(), $reason);
    rejected("cooldown $index", fn() => $source($load, $save)->get(), $reason);
    expect(count($requests()) === 3 + $index, 'renewals are limited');
    $now += 5;
}
expect($source($load, $save)->get() === 'token2', 'recovery');
foreach ([['until' => $now + 1e9] + $stored, ['token' => 'a b'] + $stored, ['client' => 'other'] + $stored, []] as $bad) {
    $stored = $bad;
    $serve([$grant('token9')]);
    expect($source($load, $save)->get() === 'token9', 'invalid stored tokens are ignored');
}

foreach ([['token_type' => 'mac'], ['access_token' => 'a b'], ['access_token' => null], ['expires_in' => 0],
    ['expires_in' => '120'], ['expires_in' => 1.5], ['expires_in' => null], ['scope' => 'other'], ['scope' => 1]] as $change) {
    $serve([$grant('token', $change)]);
    rejected('token answer with ' . key($change), fn() => $source()->get());
}
$serve([$grant('token', ['scope' => null])]);
expect($source()->get() === 'token', 'an absent scope is the requested one');
foreach ([['', 'a'], ['a b', 'a'], [$secret, ''], [$secret, 'a  b'], [$secret, 'a"b'], [$secret, "a\n"]] as [$password, $scope]) {
    rejected('service options', fn() => $service->serviceTokens($password, $scope), 'Invalid client options');
}
rejected('inspector options', fn() => $service->inspector(''), 'Invalid client options');

$inspector = $connect('api')->inspector($secret);
$active = ['active' => true, 'client_id' => 'service', 'scope' => 'demo.read demo.write', 'sub' => 'ignored'];
$expected = new Inspection(true, 'service', ['demo.read', 'demo.write']);
$serve([$ok($active)]);
expect($inspector->inspect('token') == $expected && $inspector->inspect('token') == $expected
    && $inspector->authorize('bearer token', 'demo.write') == $expected, 'active token');
expect(array_column($requests(), 'form') === array_fill(0, 3, ['token' => 'token']), 'inspections are not cached');
foreach ([['Bearer token', 'demo'], ['token', 'demo.read'], ['Basic token', 'demo.read'], ['Bearer  token', 'demo.read'],
    [null, 'demo.read'], ["Bearer token\n", 'demo.read']] as [$header, $scope]) {
    rejected('unauthorized request', fn() => $inspector->authorize($header, $scope));
}
$serve([$ok(['active' => false] + $active)]);
expect($inspector->inspect('token') == new Inspection(false, null, []), 'inactive token');
rejected('inactive token', fn() => $inspector->authorize('Bearer token', 'demo.read'));
$serve([$ok($active)]);
foreach (['', 'a b', "a\n", str_repeat('a', 257)] as $malformed) {
    expect(!$inspector->inspect($malformed)->active && $requests() === [], 'malformed tokens stay local');
}
foreach ([302, 400, 401, 403, 404, 429, 503] as $status) {
    $serve([[$status, '']]);
    rejected("inspection answered with $status", fn() => $inspector->inspect('token'), 'Issuer unavailable');
    rejected("request during $status", fn() => $inspector->authorize('Bearer token', 'demo.read'), 'Issuer unavailable');
}
foreach ([null, [], ['active' => 'true'], ['active' => true], ['active' => true, 'client_id' => ''],
    ['active' => true, 'client_id' => 'a', 'scope' => 1]] as $index => $answer) {
    $serve([$ok($answer)]);
    rejected("unclear inspection $index", fn() => $inspector->inspect('token'), 'Issuer unavailable');
}
$document['introspection_endpoint'] = 'https://other.example.test/introspect';
$serve(['/east/.well-known/openid-configuration' => [$ok($document)]]);
rejected('foreign introspection endpoint', fn() => (new Client($east, 'api'))->inspector($secret)->inspect('token'),
    'Issuer unavailable');
