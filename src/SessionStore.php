<?php
declare(strict_types=1);

namespace Authika;

use RuntimeException;

/**
 * Keeps up to ten pending sign-ins in the running PHP session. It is atomic
 * only when the session handler locks, as PHP's file handler does.
 */
final class SessionStore implements TransactionStore
{
    private const NAME = 'authika.pending';

    public function put(string $key, #[\SensitiveParameter] array $value, int $seconds): void
    {
        $pending = $this->read();
        $pending[$key] = ['until' => time() + $seconds, 'value' => $value];
        $_SESSION[self::NAME] = array_slice($pending, -10, null, true);
    }

    public function take(string $key): ?array
    {
        $entry = $this->read()[$key] ?? null;
        unset($_SESSION[self::NAME][$key]);
        return $entry !== null && $entry['until'] > time() ? $entry['value'] : null;
    }

    private function read(): array
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            throw new RuntimeException('Start the session first');
        }
        return $_SESSION[self::NAME] ?? [];
    }
}
