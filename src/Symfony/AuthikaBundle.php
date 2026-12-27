<?php
declare(strict_types=1);

namespace Authika\Symfony;

use Authika\Admin;
use Authika\KeyCache;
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
            ->children()
                ->enumNode('realm')->isRequired()->values(['east', 'west'])->end()
                ->scalarNode('cache')->defaultValue('cache.app')->cannotBeEmpty()->end()
                ->floatNode('timeout')->defaultValue(3.0)->min(0.1)->max(10)->end()
                ->scalarNode('admin_credential')->defaultNull()->end()
            ->end();
    }

    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $issuer = 'http://127.0.0.1:8081/' . $config['realm'];
        $services = $container->services();
        $services->set(KeyCache::class)
            ->factory([self::class, 'keys'])
            ->args([service($config['cache']), $issuer, $config['timeout']]);
        $services->set(SignIn::class)
            ->args([$issuer, $config['realm'] . '-web', service(KeyCache::class), $config['timeout']]);

        $credential = $config['admin_credential'];
        if ($credential === null) {
            return;
        }
        // Symfony writes literal configuration to its cache directory in plain text.
        $variables = [];
        $builder->resolveEnvPlaceholders($credential, null, $variables);
        if ($variables === []) {
            throw new InvalidArgumentException('Set authika.admin_credential from an environment variable.');
        }
        $services->set(Admin::class)->args([$config['realm'], $credential, $config['timeout']]);
    }

    /**
     * Keep public keys in the application cache so that requests share lookups.
     *
     * @internal
     */
    public static function keys(CacheItemPoolInterface $pool, string $issuer, float $timeout): KeyCache
    {
        $name = 'authika.keys.' . basename($issuer);
        return new KeyCache(
            $issuer,
            $timeout,
            static fn(): ?array => $pool->getItem($name)->get(),
            static function (array $state) use ($pool, $name): void {
                $pool->save($pool->getItem($name)->set($state)->expiresAfter(120));
            },
        );
    }
}
