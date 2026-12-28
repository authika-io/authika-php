<?php
declare(strict_types=1);

namespace Authika\Symfony;

use Symfony\Component\Security\Core\Exception\AuthenticationException;

/** The issuer gave no usable answer. The person can try again later. */
final class SignInUnavailable extends AuthenticationException
{
    public function __construct()
    {
        parent::__construct('Sign-in unavailable');
    }

    public function getMessageKey(): string
    {
        return 'Sign-in is currently unavailable.';
    }
}
