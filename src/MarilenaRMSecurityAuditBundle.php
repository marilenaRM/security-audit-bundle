<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle;

use MarilenaRM\SecurityAuditBundle\DependencyInjection\Compiler\AccessControlRulesPass;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

final class MarilenaRMSecurityAuditBundle extends AbstractBundle
{
    public function getPath(): string
    {
        return \dirname(__DIR__);
    }

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                ->arrayNode('access_check_methods')
                    ->info('Methods whose call in a controller body counts as an access check. List only methods that deny access themselves, not isGranted(), which only returns a boolean. Add your own guards, such as a base controller method that throws when no user is logged in.')
                    ->scalarPrototype()->cannotBeEmpty()->end()
                    ->defaultValue(['denyAccessUnlessGranted', 'createAccessDeniedException'])
                ->end()
            ->end();
    }

    public function loadExtension(array $config, ContainerConfigurator $configurator, ContainerBuilder $container): void
    {
        $configurator->parameters()
            ->set('marilena_rm_security_audit.access_check_methods', $config['access_check_methods']);

        $configurator->import('../config/services.php');
    }

    public function build(ContainerBuilder $container): void
    {
        $container->addCompilerPass(new AccessControlRulesPass());
    }
}
