<?php
declare(strict_types=1);

namespace Authika;

use RuntimeException;

/** The issuer gave no usable answer, or lookups are cooling down. */
final class IssuerUnavailable extends RuntimeException
{
    public function __construct()
    {
        parent::__construct('Issuer unavailable');
    }
}
