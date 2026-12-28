<?php
declare(strict_types=1);

namespace Authika;

/** A verified person. Use issuer and subject together as the account key. */
final readonly class Identity
{
    public function __construct(public string $issuer, public string $subject) {}
}
