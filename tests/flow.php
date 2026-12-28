<?php
declare(strict_types=1);

// Included by unit.php after http.php. Runs whole sign-ins against the local fixture server.
use Authika\Client;
use Authika\Session;
use Authika\SessionStore;
use Authika\Start;
use Firebase\JWT\JWT;

$callback = 'https://app.example.test/callback';
$app = Client::demo($east, 'east-web', 3.0, $oldKeys);
$sent = fn(string $path): array => array_values(array_filter($requests(), fn($r) => $r['url'] === $east . $path));
$query = function (Start $start): array {
    parse_str(parse_url($start->url, PHP_URL_QUERY), $fields);
    return $fields;
};
$answers = function (Start $start, array $change = []) use ($query, $sign, $claims): array {
    return array_filter($change + ['token_type' => 'Bearer', 'access_token' => 'access1', 'refresh_token' => 'refresh1',
        'id_token' => $sign(['nonce' => $query($start)['nonce']] + $claims)], fn($value) => $value !== null);
};
$back = fn(Start $start, array $change = []): string => http_build_query($change
    + ['code' => 'code1', 'state' => $query($start)['state'], 'iss' => $east]);
$issue = fn(array ...$tokens) => $serve(['/east/userinfo' => [$ok(['sub' => 'east-alice'])],
    '/east/token' => array_map($ok, $tokens), '/east/revoke' => [[200, '']]]);
$renewed = ['token_type' => 'bearer', 'access_token' => 'access2', 'refresh_token' => 'refresh2'];

$flow = $app->signIn($callback);
$start = $flow->start();
$fields = $query($start);
expect(array_diff_key($fields, ['state' => 1, 'nonce' => 1, 'code_challenge' => 1]) === ['client_id' => 'east-web',
    'redirect_uri' => $callback, 'response_type' => 'code', 'scope' => 'openid', 'code_challenge_method' => 'S256'],
    'authorization request');
$issue($answers($start), $renewed);
$session = $flow->finish($start->handle, $back($start));
$form = $sent('/token')[0]['form'];
expect($session->identity == $alice && $session->accessToken() === 'access1', 'whole sign-in');
expect(rtrim(strtr(base64_encode(hash('sha256', $form['code_verifier'], true)), '+/', '-_'), '=')
    === $fields['code_challenge'] && $form['client_id'] === 'east-web' && $form['code'] === 'code1'
    && $sent('/token')[0]['authorization'] === null, 'code exchange of a public client');
rejected('repeated callback', fn() => $flow->finish($start->handle, $back($start)));
expect($session->refresh() === 'access2' && $sent('/token')[1]['form']['refresh_token'] === 'refresh1', 'refresh');
$resumed = $flow->resume(json_decode(json_encode($session->save()), true));
$resumed->signOut();
$resumed->signOut();
expect(array_column(array_column($sent('/revoke'), 'form'), 'token') === ['refresh2'], 'sign-out is sent once');
expect($resumed->accessToken() === null, 'sign-out ends local access');
rejected('refresh after sign-out', fn() => $resumed->refresh());
rejected('save after sign-out', fn() => $resumed->save());
rejected('foreign saved session', fn() => $flow->resume(['issuer' => $east . '2'] + $session->save()));
rejected('serialized session', fn() => serialize($session), 'Session cannot be serialized');
ob_start();
var_dump($session);
expect(!str_contains(ob_get_clean(), 'refresh2'), 'tokens are hidden from dumps');
rejected('sign-out address of the demo', fn() => $session->signOutUrl(), 'Issuer unavailable');

$other = $flow->start();
$issue($renewed);
foreach (['state' => ['state' => 'forged'], 'foreign state' => ['state' => $query($other)['state']],
    'issuer' => ['iss' => $east . '2'], 'missing issuer' => ['iss' => null], 'missing code' => ['code' => ''],
    'repeatable error' => ['error' => 'access_denied']] as $name => $change) {
    $start = $flow->start();
    rejected("callback with wrong $name", fn() => $flow->finish($start->handle, $back($start, $change)));
    rejected("retry after wrong $name", fn() => $flow->finish($start->handle, $back($start)));
}
$start = $flow->start();
rejected('repeated parameter', fn() => $flow->finish($start->handle, 'state=x&' . $back($start)));
$start = $flow->start();
foreach ([null, '', 'x', $start->handle . "\n"] as $handle) {
    rejected('other browser', fn() => $flow->finish($handle, $back($start)));
}
expect($requests() === [], 'refused callbacks stay local');

foreach (['type' => ['token_type' => 'mac'], 'access token' => ['access_token' => 'a b'],
    'refresh token' => ['refresh_token' => null], 'ID token' => ['id_token' => 1]] as $name => $change) {
    $start = $flow->start();
    $issue($answers($start, $change));
    rejected("answer with wrong $name", fn() => $flow->finish($start->handle, $back($start)));
}
$saved = $session->save();
foreach ([503 => 'Issuer unavailable', 302 => 'Issuer unavailable', 400 => 'Login rejected', 401 => 'Login rejected']
    as $status => $reason) {
    $lost = $flow->resume($saved);
    $serve([[$status, '']]);
    rejected("refresh answered with $status", fn() => $lost->refresh(), $reason);
    rejected("second refresh after $status", fn() => $lost->refresh());
    expect(count($requests()) === 1 && $lost->accessToken() === null, "refresh is not repeated after $status");
}
$issue(['refresh_token' => 'refresh2'] + $renewed);
rejected('unchanged refresh token', fn() => $flow->resume($saved)->refresh());

$private = $app->signIn($callback, clientSecret: $secret, scope: 'openid profile');
$start = $private->start();
$issue($answers($start));
$private->finish($start->handle, $back($start));
expect($sent('/token')[0]['authorization'] === 'Basic ' . base64_encode("east-web:$secret")
    && !isset($sent('/token')[0]['form']['client_id']) && $query($start)['scope'] === 'openid profile',
    'a client secret travels only in the header');

foreach (['http://app.example.test/', $callback . '#x', '/callback', 'https://u@app.example.test/', "$callback\n"] as $bad) {
    rejected('redirect ' . trim($bad), fn() => $app->signIn($bad), 'Invalid redirect URI');
}
foreach ([['scope' => 'profile'], ['clientSecret' => 'a b']] as $options) {
    rejected('option ' . key($options), fn() => $app->signIn($callback, ...$options), 'Invalid sign-in options');
}

$document = ['issuer' => $east];
foreach (['jwks_uri' => 'keys', 'userinfo_endpoint' => 'userinfo', 'end_session_endpoint' => 'logout'] as $name => $path) {
    $document[$name] = "$east/$path";
}
$serve(['/east/.well-known/openid-configuration' => [$ok($document + ['token_endpoint' => 'https://other.test/token'])]]);
$found = (new Client($east, 'east-web'))->signIn($callback);
expect($found->resume($saved)->signOutUrl('https://app.example.test/bye') === "$east/logout?" . http_build_query([
    'id_token_hint' => $saved['id_token'], 'post_logout_redirect_uri' => 'https://app.example.test/bye']),
    'sign-out address');
rejected('foreign token endpoint', fn() => $found->resume($saved)->refresh(), 'Issuer unavailable');

$_SESSION = [];
$store = new SessionStore();
$store->put('old', ['state' => 'a'], 0);
expect($store->take('old') === null, 'pending sign-ins expire');
for ($i = 0; $i < 11; $i++) {
    $store->put("key$i", ['state' => 'a'], 60);
}
expect($store->take('key0') === null && $store->take('key10') === ['state' => 'a'] && $store->take('key10') === null,
    'pending sign-ins are limited and used once');
session_destroy();
