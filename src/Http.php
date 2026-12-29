<?php
declare(strict_types=1);

namespace Authika;

/** One request with one deadline, without redirects, proxies or retries. @internal */
final class Http
{
    /**
     * @return array{int, ?string}|null Status and body, no body when it is too
     *     large, or null when no usable response arrived.
     */
    public static function send(
        string $url,
        float $timeout,
        int $limit,
        #[\SensitiveParameter] ?string $bearer = null,
        #[\SensitiveParameter] ?array $form = null,
        #[\SensitiveParameter] ?string $basic = null
    ): ?array {
        $body = '';
        $fits = true;
        $milliseconds = max(1, (int) ($timeout * 1000));
        $handle = curl_init();
        curl_setopt_array($handle, [
            CURLOPT_URL => $url,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROXY => '',
            CURLOPT_NOSIGNAL => true,
            CURLOPT_FORBID_REUSE => true,
            CURLOPT_CONNECTTIMEOUT_MS => $milliseconds,
            CURLOPT_TIMEOUT_MS => $milliseconds,
            CURLOPT_HTTPHEADER => $basic !== null ? ['Authorization: Basic ' . base64_encode($basic)]
                : ($bearer === null ? [] : ['Authorization: Bearer ' . $bearer]),
            CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$body, &$fits, $limit): int {
                $fits = strlen($body) + strlen($chunk) <= $limit;
                $body .= $fits ? $chunk : '';
                // Any other length than that of the chunk ends the transfer.
                return $fits ? strlen($chunk) : -1;
            },
        ]);
        if ($form !== null) {
            curl_setopt($handle, CURLOPT_POSTFIELDS, http_build_query($form));
        }
        $complete = curl_exec($handle);
        if ($complete === false && $fits) {
            return null;
        }
        return [curl_getinfo($handle, CURLINFO_RESPONSE_CODE), $fits ? $body : null];
    }

    /**
     * Return the object of a 200 answer, or null when it is too large or something else.
     *
     * @throws LoginRejected for HTTP 401 and 403
     * @throws IssuerUnavailable without a usable answer
     */
    public static function json(string $url, float $timeout, #[\SensitiveParameter] ?string $bearer = null): ?array
    {
        return self::object(self::send($url, $timeout, 16384, $bearer), [401, 403]);
    }

    /**
     * Send a form once. HTTP 400 and 401 mean that the issuer refused it.
     *
     * @throws LoginRejected
     * @throws IssuerUnavailable
     */
    public static function post(
        string $url,
        float $timeout,
        #[\SensitiveParameter] array $form,
        #[\SensitiveParameter] ?string $basic
    ): ?array {
        return self::object(self::send($url, $timeout, 16384, null, $form, $basic), [400, 401]);
    }

    private static function object(#[\SensitiveParameter] ?array $reply, array $refusals): ?array
    {
        [$status, $body] = $reply ?? [0, null];
        if (in_array($status, $refusals, true)) {
            throw new LoginRejected();
        }
        if ($status !== 200) {
            throw new IssuerUnavailable();
        }
        $value = $body === null ? null : json_decode($body, true, 32);
        return is_array($value) ? $value : null;
    }

    private function __construct() {}
}
