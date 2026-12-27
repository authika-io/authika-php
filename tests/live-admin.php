<?php
declare(strict_types=1);

// Reads {realm, admin, viewer, foreign} from the Authika test runner on stdin.
require dirname(__DIR__) . '/vendor/autoload.php';

function refused(string $reason, callable $attempt): void
{
    try {
        $attempt();
    } catch (Authika\AdminException $error) {
        if ($error->reason === $reason) {
            return;
        }
    }
    throw new LogicException("Expected $reason");
}

$in = json_decode(stream_get_contents(STDIN, 4096), true, 4, JSON_THROW_ON_ERROR);
refused('invalid', fn() => new Authika\Admin($in['realm'], $in['foreign']));
$users = (new Authika\Admin($in['realm'], $in['admin']))->users;
$reader = (new Authika\Admin($in['realm'], $in['viewer']))->users;
$names = ['php-a', 'php-b', 'php-c'];
foreach ($names as $name) {
    $users->create($name, 'demo');
}
$ids = array_column(iterator_to_array($reader->all(2), false), 'id');
if (array_values(array_filter($ids, fn($id) => str_starts_with($id, 'php-'))) !== $names) {
    throw new LogicException('Unexpected listing');
}
$version = $reader->read('php-a')['version'];
refused('denied', fn() => $reader->update('php-a', 'other', $version));
$updated = $users->update('php-a', 'other', $version);
refused('conflict', fn() => $users->disable('php-a', $version));
$disabled = $users->disable('php-a', $updated['version']);
$enabled = $users->enable('php-a', $disabled['version']);
if ($disabled['enabled'] || !$enabled['enabled']) {
    throw new LogicException('Unexpected state');
}
$users->delete('php-a', $enabled['version']);
refused('not_found', fn() => $users->read('php-a'));
echo "PHP admin lifecycle, paging, denial and conflict passed\n";
