<?php
declare(strict_types=1);

namespace Authika;

use RuntimeException;

/**
 * One realm and one of its service credentials. No call can select another realm.
 *
 * Only reads and listings are retried. A write that ends as unavailable may
 * have been applied, so read the record before trying again.
 */
final class Admin
{
    public readonly AdminRecords $users;
    public readonly AdminRecords $clients;

    public function __construct(
        string $realm,
        #[\SensitiveParameter] string $credential,
        float $timeout = 3.0,
        int $retryDelayMs = 100
    ) {
        // Realm credentials only. Least privilege excludes the platform operator.
        if (!preg_match(AdminContract::SLUG, $realm)
            || !preg_match('/^[a-z0-9-]+:[A-Za-z0-9_-]{43}$/D', $credential)
            || !str_starts_with($credential, $realm . '-')
            || !is_finite($timeout) || $timeout <= 0 || $timeout > 10
            || $retryDelayMs < 0 || $retryDelayMs > 1000) {
            throw new AdminException('invalid');
        }
        // Closures keep the credential out of dumps and stack traces.
        $send = static fn(string $kind) => static fn(#[\SensitiveParameter] array $fields): mixed => self::call(
            ['credential' => $credential, 'realm' => $realm, 'kind' => $kind] + $fields, $timeout, $retryDelayMs);
        $this->users = new AdminRecords($send('user'));
        $this->clients = new AdminRecords($send('client'));
    }

    public function __serialize(): array
    {
        throw new RuntimeException('Admin cannot be serialized');
    }

    public function __debugInfo(): array
    {
        return [];
    }

    private static function call(#[\SensitiveParameter] array $form, float $timeout, int $delay): mixed
    {
        $attempts = in_array($form['operation'], AdminContract::RETRYABLE, true) ? 3 : 1;
        for ($attempt = 1; ; $attempt++) {
            [$status, $body] = Http::send(AdminContract::ENDPOINT, $timeout, 65536, form: $form) ?? [503, ''];
            if ($status === 200) {
                $value = $body === null ? null : json_decode($body, true, 8);
                if ($body === null || json_last_error() !== JSON_ERROR_NONE) {
                    throw new AdminException('invalid_response');
                }
                return $value;
            }
            $reason = AdminContract::ERRORS[$status] ?? 'invalid_response';
            if ($reason !== 'unavailable' || $attempt >= $attempts) {
                throw new AdminException($reason);
            }
            usleep($delay * 1000 * 2 ** ($attempt - 1));
        }
    }
}
