<?php
declare(strict_types=1);

namespace Authika;

/** What the issuer says about an access token. An inactive one has no other data. */
final readonly class Inspection
{
    /** @param list<string> $scopes */
    public function __construct(public bool $active, public ?string $clientId, public array $scopes) {}
}
