<?php
declare(strict_types=1);

namespace Authika\Laravel;

use Authika\TransactionStore;
use Illuminate\Contracts\Cache\Repository;

/** Keeps pending sign-ins in a Laravel cache. All servers of the application need the same one. */
final class CacheStore implements TransactionStore
{
    public function __construct(private readonly Repository $cache) {}

    public function put(string $key, #[\SensitiveParameter] array $value, int $seconds): void
    {
        $this->cache->put("authika.pending.$key", $value, $seconds);
    }

    public function take(string $key): ?array
    {
        $value = $this->cache->get("authika.pending.$key");
        // Laravel's pull is not atomic, but only one caller can add the mark. It outlives the value.
        if (!is_array($value) || !$this->cache->add("authika.used.$key", true, 1200)) {
            return null;
        }
        $this->cache->forget("authika.pending.$key");
        return $value;
    }
}
