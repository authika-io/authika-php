<?php
declare(strict_types=1);

namespace Authika\Symfony;

use Authika\Admin;
use Authika\Client;
use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Exception\InvalidArgumentException;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

/** Registers sign-in and, with a credential, administration of one configured realm. */
final class AuthikaBundle extends AbstractBundle
{
    protected string $extensionAlias = 'authika';

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->validate()
                ->ifTrue(static fn(array $c): bool => isset($c['realm']) === (isset($c['issuer']) || isset($c['audience']))
                    || isset($c['issuer']) !== isset($c['audience']))
                ->thenInvalid('Set either authika.issuer with authika.audience, or authika.realm for the demo.')
            ->end()
            ->validate()
                ->ifTrue(static fn(array $c): bool => isset($c['admin_credential']) && !isset($c['realm']))
                ->thenInvalid('authika.admin_credential works only with authika.realm.')
            ->end()
            ->children()
                ->scalarNode('issuer')->defaultNull()->end()
                ->scalarNode('audience')->defaultNull()->end()
                ->enumNode('realm')->defaultNull()->values([null, 'east', 'west'])->end()
                ->scalarNode('cache')->defaultValue('cache.app')->cannotBeEmpty()->end()
                ->floatNode('timeout')->defaultValue(3.0)->min(0.1)->max(10)->end()
                ->scalarNode('admin_credential')->defaultNull()->end()
            ->end();
    }

    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $demo = $config['realm'] !== null;
        $services = $container->services();
        $services->set(Client::class)
            ->factory([self::class, 'client'])
            ->args([
                service($config['cache']),
                $demo ? 'http://127.0.0.1:8081/' . $config['realm'] : $config['issuer'],
                $demo ? $config['realm'] . '-web' : $config['audience'],
                $config['timeout'],
                $demo,
            ]);
        $services->set(SignIn::class)->args([service(Client::class)]);

        $credential = $config['admin_credential'];
        if ($credential === null) {
            return;
        }
        // Symfony writes literal configuration to its cache directory in plain text.
        if (!preg_match('/^%env\([^()%]+\)%$/D', (string) $builder->resolveEnvPlaceholders($credential))) {
            throw new InvalidArgumentException('Set all of authika.admin_credential from one environment variable.');
        }
        $services->set(Admin::class)->args([$config['realm'], $credential, $config['timeout']]);
    }

    /**
     * Keep public keys in the application cache so that requests share lookups.
     *
     * @internal
     */
    public static function client(
        CacheItemPoolInterface $pool,
        string $issuer,
        string $audience,
        float $timeout,
        bool $demo
    ): Client {
        $name = 'authika.keys.' . hash('sha256', $issuer);
        $load = static fn(): ?array => $pool->getItem($name)->get();
        $save = static function (array $state) use ($pool, $name): void {
            $pool->save($pool->getItem($name)->set($state)->expiresAfter(120));
        };
        return $demo ? Client::demo($issuer, $audience, $timeout, load: $load, save: $save)
            : new Client($issuer, $audience, $timeout, load: $load, save: $save);
    }
}
