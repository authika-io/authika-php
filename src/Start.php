<?php
declare(strict_types=1);

namespace Authika;

/** Redirect to the URL and keep the handle in an HttpOnly, SameSite=Lax cookie or in the session. */
final readonly class Start
{
    public function __construct(public string $url, #[\SensitiveParameter] public string $handle) {}
}
