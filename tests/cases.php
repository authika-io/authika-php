<?php
declare(strict_types=1);

// Reads sign-ins from the shared case runner on stdin and prints their outcomes.
require dirname(__DIR__) . '/vendor/autoload.php';

$in = json_decode(stream_get_contents(STDIN), true, 8, JSON_THROW_ON_ERROR);
$client = new Authika\Client($in['issuer'], $in['audience']);
$outcomes = [];
foreach ($in['logins'] as $index => $item) {
    if ($index === 1) {
        usleep((int) ($in['pause'] * 1_000_000));
    }
    try {
        $client->login($item['nonce'])->verify($item['id_token'], $item['access_token']);
        $outcomes[] = 'ok';
    } catch (Authika\LoginRejected) {
        $outcomes[] = 'denied';
    } catch (Authika\IssuerUnavailable) {
        $outcomes[] = 'unavailable';
    }
}
echo json_encode($outcomes), "\n";
