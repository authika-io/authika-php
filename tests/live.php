<?php
declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

try {
    $data = json_decode(stream_get_contents(STDIN, 32768), true, 12, JSON_THROW_ON_ERROR);
    $login = Authika\Client::demo($data['issuer'], $data['audience'])->login($data['nonce']);
    $identity = $login->verify($data['id_token'], $data['access_token']);
    if ($identity != new Authika\Identity($data['issuer'], basename($data['issuer']) . '-alice')) {
        exit(1);
    }
    try {
        $login->verify($data['id_token'], $data['access_token']);
        exit(1);
    } catch (Authika\LoginRejected) {
        echo "Verification, UserInfo and replay checks passed\n";
    }
} catch (Throwable) {
    fwrite(STDERR, "Sign-in failed\n");
    exit(1);
}
