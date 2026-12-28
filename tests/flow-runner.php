<?php
declare(strict_types=1);

// Runs one sign-in at a time for the shared flow test. One JSON command and one answer per line.
use Authika\{Client, IssuerUnavailable, LoginRejected, TransactionStore};

require dirname(__DIR__) . '/vendor/autoload.php';

/** One process handles all commands, so an array is enough. */
$store = new class implements TransactionStore {
    private array $entries = [];

    public function put(string $key, array $value, int $seconds): void
    {
        $this->entries[$key] = $value;
    }

    public function take(string $key): ?array
    {
        $value = $this->entries[$key] ?? null;
        unset($this->entries[$key]);
        return $value;
    }
};
$signIn = $session = null;
while (($line = fgets(STDIN)) !== false) {
    $in = json_decode($line, true, 8, JSON_THROW_ON_ERROR);
    try {
        switch ($in['command']) {
            case 'configure':
                $signIn = (new Client($in['issuer'], $in['audience']))
                    ->signIn($in['redirect_uri'], $store, $in['client_secret']);
                $answer = new stdClass();
                break;
            case 'start':
                $answer = $signIn->start();
                break;
            case 'finish':
                $session = $signIn->finish($in['handle'], $in['query']);
                $answer = ['issuer' => $session->identity->issuer, 'sub' => $session->identity->subject,
                    'access_token' => $session->accessToken()];
                break;
            case 'refresh':
                // PHP has no callers that could share a session object at the same time.
                $session->refresh();
                $session = $signIn->resume($session->save());
                $answer = ['access_token' => $session->accessToken(), 'shared' => true];
                break;
            case 'sign_out':
                $session->signOut();
                $answer = new stdClass();
        }
    } catch (LoginRejected) {
        $answer = ['error' => 'denied'];
    } catch (IssuerUnavailable) {
        $answer = ['error' => 'unavailable'];
    }
    echo json_encode($answer), "\n";
}
