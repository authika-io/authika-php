<?php
declare(strict_types=1);

// Router for PHP's development server. Records each request and plays back replies.
$directory = getenv('AUTHIKA_FIXTURE');
if ($_SERVER['REQUEST_URI'] === '/ready') {
    return;
}
$log = $directory . '/requests.json';
$requests = is_file($log) ? json_decode(file_get_contents($log), true) : [];
$requests[] = [
    'method' => $_SERVER['REQUEST_METHOD'],
    'url' => 'http://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'],
    'authorization' => $_SERVER['HTTP_AUTHORIZATION'] ?? null,
    'form' => $_POST,
];
file_put_contents($log, json_encode($requests));
$replies = json_decode(file_get_contents($directory . '/replies.json'), true);
$reply = $replies[$_SERVER['REQUEST_URI']] ?? $replies;
[$status, $body] = $reply[min(count($requests), count($reply)) - 1];
if ($status === 0) {
    sleep(1);
}
http_response_code($status > 0 ? $status : 200);
if ($status === 302) {
    header('Location: /followed');
}
if ($status === -1) {
    foreach (str_split($body) as $byte) {
        echo $byte;
        flush();
        usleep(50000);
    }
    return;
}
echo $body;
