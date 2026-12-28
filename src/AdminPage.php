<?php
declare(strict_types=1);

namespace Authika;

/** Records in ID order. Pass next as cursor until it is null. */
final readonly class AdminPage
{
    /** @param list<AdminRecord> $items */
    public function __construct(public array $items, public ?string $next) {}
}
