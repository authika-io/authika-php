<?php
declare(strict_types=1);

namespace Authika;

/** The state of a user or client. The version guards the next change. */
final readonly class AdminRecord
{
    public function __construct(
        public string $id,
        public string $label,
        public bool $enabled,
        public string $version
    ) {}
}
