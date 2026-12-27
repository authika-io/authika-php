<?php
declare(strict_types=1);

namespace Authika;

use RuntimeException;

/**
 * A failed admin operation. The reason is stable and carries no request data:
 * invalid, unauthorized, denied, not_found, conflict, unavailable or invalid_response.
 */
final class AdminException extends RuntimeException
{
    public function __construct(public readonly string $reason)
    {
        parent::__construct('Admin request failed: ' . $reason);
    }
}
