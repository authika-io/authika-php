<?php
declare(strict_types=1);

namespace Authika;

/** Keeps pending sign-ins between two requests. */
interface TransactionStore
{
    /** @param array<string, string> $value */
    public function put(string $key, #[\SensitiveParameter] array $value, int $seconds): void;

    /**
     * Return and remove the value in one atomic step, or null when it is
     * missing or expired.
     *
     * @return ?array<string, string>
     */
    public function take(string $key): ?array;
}
