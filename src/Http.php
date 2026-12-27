<?php
declare(strict_types=1);

namespace Authika;

/** Fixed-destination requests without redirects. @internal */
final class Http
{
    /** @return array{int, string}|null Status and body, or null when no usable response arrived. */
    public static function send(
        string $url,
        float $timeout,
        int $limit,
        #[\SensitiveParameter] ?string $bearer = null,
        #[\SensitiveParameter] ?array $form = null
    ): ?array {
        $header = ['Connection: close'];
        $options = ['method' => 'GET'];
        if ($bearer !== null) {
            $header[] = 'Authorization: Bearer ' . $bearer;
        }
        if ($form !== null) {
            $header[] = 'Content-Type: application/x-www-form-urlencoded';
            $options = ['method' => 'POST', 'content' => http_build_query($form)];
        }
        $context = stream_context_create(['http' => $options + [
            'header' => $header,
            'timeout' => $timeout,
            'follow_location' => 0,
            'max_redirects' => 0,
            'ignore_errors' => true,
        ]]);
        $http_response_header = [];
        $body = @file_get_contents($url, false, $context, 0, $limit + 1);
        $headers = function_exists('http_get_last_response_headers')
            ? http_get_last_response_headers() : $http_response_header;
        if ($body === false || strlen($body) > $limit
            || !preg_match('~^HTTP/1\.[01] (\d{3})(?: |$)~', $headers[0] ?? '', $match)) {
            return null;
        }
        return [(int) $match[1], $body];
    }

    private function __construct() {}
}
