<?php
declare(strict_types=1);

namespace Authika;

use Closure;
use Generator;

/** Users or clients of one realm. Obtain it from Admin. */
final class AdminRecords
{
    /** @internal */
    public function __construct(#[\SensitiveParameter] private readonly Closure $send) {}

    public function __debugInfo(): array
    {
        return [];
    }

    /** Return one page of records with an ID after the cursor. */
    public function list(int $limit = AdminContract::MAX_PAGE, ?string $cursor = null): AdminPage
    {
        self::check($limit >= 1 && $limit <= AdminContract::MAX_PAGE);
        self::check($cursor === null || self::slug($cursor));
        $page = ($this->send)(['operation' => 'list', 'limit' => $limit]
            + ($cursor === null ? [] : ['cursor' => $cursor]));
        self::check(is_array($page) && is_array($page['items'] ?? null) && array_is_list($page['items'])
            && count($page['items']) <= $limit && array_key_exists('next', $page), 'invalid_response');
        $items = [];
        $last = $cursor ?? '';
        foreach ($page['items'] as $item) {
            // Strictly increasing IDs guarantee that paging terminates.
            self::check(is_array($item) && self::slug($item['id'] ?? null) && strcmp($item['id'], $last) > 0,
                'invalid_response');
            $last = $item['id'];
            $items[] = self::record($last, $item);
        }
        self::check($page['next'] === null || ($items !== [] && $page['next'] === $last), 'invalid_response');
        return new AdminPage($items, $page['next']);
    }

    /**
     * Yield every record, one page at a time.
     *
     * @return Generator<int, AdminRecord>
     */
    public function all(int $limit = AdminContract::MAX_PAGE): Generator
    {
        $cursor = null;
        do {
            $page = $this->list($limit, $cursor);
            foreach ($page->items as $item) {
                yield $item;
            }
            $cursor = $page->next;
        } while ($cursor !== null);
    }

    public function read(string $id): AdminRecord
    {
        return self::record($id, $this->change('read', $id));
    }

    public function create(string $id, string $label): AdminRecord
    {
        return self::record($id, $this->change('create', $id, ['label' => $label]));
    }

    public function update(string $id, string $label, string $version): AdminRecord
    {
        return self::record($id, $this->change('update', $id, ['label' => $label, 'version' => $version]));
    }

    public function disable(string $id, string $version): AdminRecord
    {
        return self::record($id, $this->change('disable', $id, ['version' => $version]));
    }

    public function enable(string $id, string $version): AdminRecord
    {
        return self::record($id, $this->change('enable', $id, ['version' => $version]));
    }

    public function delete(string $id, string $version): void
    {
        self::check($this->change('delete', $id, ['version' => $version]) === null, 'invalid_response');
    }

    private function change(string $operation, string $id, array $fields = []): mixed
    {
        self::check(self::slug($id) && (!isset($fields['label']) || self::slug($fields['label']))
            && (!isset($fields['version']) || preg_match(AdminContract::REVISION, $fields['version'])));
        return ($this->send)(['operation' => $operation, 'id' => $id] + $fields);
    }

    private static function record(string $id, mixed $value): AdminRecord
    {
        self::check(is_array($value) && self::slug($value['label'] ?? null) && is_bool($value['enabled'] ?? null)
            && is_string($value['version'] ?? null) && preg_match(AdminContract::REVISION, $value['version']),
            'invalid_response');
        return new AdminRecord($id, $value['label'], $value['enabled'], $value['version']);
    }

    private static function slug(mixed $value): bool
    {
        return is_string($value) && preg_match(AdminContract::SLUG, $value) === 1;
    }

    private static function check(mixed $condition, string $reason = 'invalid'): void
    {
        if (!$condition) {
            throw new AdminException($reason);
        }
    }
}
