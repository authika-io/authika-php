<?php
declare(strict_types=1);

namespace Authika;

use RuntimeException;

/** The sign-in or session is invalid. Carries no detail about the tokens. */
final class LoginRejected extends RuntimeException
{
    public function __construct()
    {
        parent::__construct('Login rejected');
    }
}
