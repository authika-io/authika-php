<?php
declare(strict_types=1);

namespace Authika;

use Closure;
use InvalidArgumentException;
use RuntimeException;
use SensitiveParameter;
use Throwable;

/** Access tokens of a machine client. Obtain it from Client::serviceTokens. */
final class ServiceTokens
{
    private const COOLDOWN = 5;
    private const MARGIN = 30;
    private const LONGEST = 86400;

    private readonly Endpoint $endpoint;
    /** @var list<string> */
    private readonly array $requested;
    private readonly string $client;
    private readonly Closure $clock;
    private ?array $state = null;

    /** @internal */
    public function __construct(
        Client $client,
        #[SensitiveParameter] string $clientSecret,
        private readonly string $scope,
        private readonly ?Closure $load = null,
        private readonly ?Closure $save = null,
        ?Closure $clock = null
    ) {
        $requested = Endpoint::scopes($scope);
        if ($requested === null || !Endpoint::opaque($clientSecret)) {
            throw new InvalidArgumentException('Invalid client options');
        }
        $this->requested = $requested;
        $this->endpoint = new Endpoint($client, $clientSecret);
        $this->client = "$client->issuer $client->audience $scope";
        $this->clock = $clock ?? time(...);
    }

    public function __debugInfo(): array
    {
        return ['scope' => $this->scope];
    }

    public function __serialize(): array
    {
        throw new RuntimeException('ServiceTokens cannot be serialized');
    }

    /**
     * Return a live access token.
     *
     * @throws LoginRejected when the issuer refuses the client or scope
     * @throws IssuerUnavailable
     */
    public function get(): string
    {
        $now = ($this->clock)();
        $state = $this->restore($now);
        if ($now < $state['renew']) {
            return $state['token'];
        }
        if ($now >= $state['retry']) {
            try {
                $state = $this->request($now);
                $this->store($state);
                return $state['token'];
            } catch (LoginRejected) {
                $state = ['token' => '', 'until' => 0, 'refused' => true] + $state;
            } catch (IssuerUnavailable) {
                $state['refused'] = false;
            }
            $state['retry'] = $now + self::COOLDOWN;
            $this->store($state);
        }
        // An outage leaves an unexpired token usable.
        if (($this->clock)() < $state['until']) {
            return $state['token'];
        }
        throw $state['refused'] ? new LoginRejected() : new IssuerUnavailable();
    }

    private function request(int $now): array
    {
        $answer = $this->endpoint->post('token', ['grant_type' => 'client_credentials', 'scope' => $this->scope]);
        $type = $answer['token_type'] ?? null;
        $token = $answer['access_token'] ?? null;
        $life = $answer['expires_in'] ?? null;
        $granted = isset($answer['scope']) ? Endpoint::scopes($answer['scope']) : $this->requested;
        if (!is_string($type) || strtolower($type) !== 'bearer' || !Endpoint::opaque($token)
            || !is_int($life) || $life < 1 || $granted === null || array_diff($this->requested, $granted)) {
            throw new LoginRejected();
        }
        $life = min($life, self::LONGEST);
        return ['client' => $this->client, 'token' => $token, 'until' => $now + $life,
            'renew' => $now + $life - min(self::MARGIN, intdiv($life, 2)), 'retry' => 0, 'refused' => false];
    }

    private function restore(int $now): array
    {
        $state = $this->state;
        if ($this->load !== null) {
            try {
                $state = ($this->load)() ?? $state;
            } catch (Throwable) {
                // This process keeps its own copy.
            }
        }
        // Never trust a stored deadline beyond what this class would have written.
        if (!is_array($state) || ($state['client'] ?? null) !== $this->client
            || !is_int($state['until'] ?? null) || $state['until'] > $now + self::LONGEST
            || !is_int($state['renew'] ?? null) || $state['renew'] > max($state['until'], $now)
            || !is_int($state['retry'] ?? null) || $state['retry'] > $now + self::COOLDOWN
            || !is_bool($state['refused'] ?? null)
            || ($state['until'] > 0 && !Endpoint::opaque($state['token'] ?? null))) {
            return ['client' => $this->client, 'token' => '', 'until' => 0, 'renew' => 0, 'retry' => 0, 'refused' => false];
        }
        return $state;
    }

    private function store(#[SensitiveParameter] array $state): void
    {
        $this->state = $state;
        try {
            if ($this->save !== null) {
                ($this->save)($state);
            }
        } catch (Throwable) {
            // This process keeps its own copy.
        }
    }
}
