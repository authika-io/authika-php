<?php
declare(strict_types=1);

namespace Authika;

use SensitiveParameter;

/** Sends forms of one application to the issuer. @internal */
final class Endpoint
{
    public function __construct(
        private readonly Client $client,
        #[SensitiveParameter] private readonly ?string $secret
    ) {}

    public function __debugInfo(): array
    {
        return [];
    }

    /** Send a form once. A lost answer may have consumed the code or token. */
    public function post(string $name, #[SensitiveParameter] array $form): ?array
    {
        if ($this->secret === null) {
            $form['client_id'] = $this->client->audience;
        }
        return $this->client->post($name, $form, $this->secret);
    }

    public static function opaque(mixed $value): bool
    {
        return is_string($value) && preg_match('/^[A-Za-z0-9_-]{1,256}$/D', $value) === 1;
    }

    /** Split a list of scopes, or return null when it is malformed. @return ?list<string> */
    public static function scopes(mixed $value): ?array
    {
        return is_string($value) && strlen($value) <= 1024
            && preg_match('/^[!#-\[\]-~]+( [!#-\[\]-~]+)*$/D', $value) ? explode(' ', $value) : null;
    }
}
