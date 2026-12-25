<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Fixtures;

use MarilenaRM\SecurityAuditBundle\MarilenaRMSecurityAuditBundle;
use MarilenaRM\SecurityAuditBundle\Tests\Fixtures\Controller\ParameterController;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

/**
 * An application whose access depends on the value of the route parameters.
 */
final class ParameterKernel extends Kernel
{
    use MicroKernelTrait;

    public function __construct()
    {
        parent::__construct('test', false);
    }

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        yield new SecurityBundle();
        yield new MarilenaRMSecurityAuditBundle();
    }

    public function getProjectDir(): string
    {
        return __DIR__;
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir().'/security-audit-bundle-tests/parameters/cache';
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir().'/security-audit-bundle-tests/log';
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $container->extension('framework', [
            'test' => true,
            'secret' => 'test',
            'http_method_override' => false,
            'handle_all_throwables' => true,
            'php_errors' => ['log' => true],
            'router' => ['utf8' => true],
        ]);
        $container->extension('security', [
            'providers' => ['users' => ['memory' => ['users' => []]]],
            'firewalls' => ['main' => ['lazy' => true, 'provider' => 'users', 'http_basic' => null]],
            'access_control' => [
                // Narrower than the routes they are meant to protect.
                ['path' => '^/document/\d+$', 'roles' => 'ROLE_ADMIN'],
                ['path' => '^/(en|fr)/panel', 'roles' => 'ROLE_ADMIN'],
                // Matches /{_locale}/shop only for values found in the rule itself.
                ['path' => '^/(es|pt)/shop', 'roles' => 'ROLE_ADMIN'],
                // As wide as the route.
                ['path' => '^/invoice/', 'roles' => 'ROLE_ADMIN'],
                ['path' => '^/members$', 'roles' => 'ROLE_ADMIN'],
                // Dead: nothing serves it.
                ['path' => '^/backoffice/users', 'roles' => 'ROLE_ADMIN'],
            ],
        ]);
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $controller = static fn (string $method): array => [ParameterController::class, $method];

        $routes->add('document', '/document/{slug}')->controller($controller('open'))->methods(['GET']);
        $routes->add('document_delete', '/document/{slug}')->controller($controller('open'))->methods(['DELETE']);
        $routes->add('panel', '/{_locale}/panel')->controller($controller('open'))->methods(['GET']);
        $routes->add('shop', '/{_locale}/shop')->controller($controller('open'))->methods(['GET']);
        $routes->add('invoice', '/invoice/{id}')->controller($controller('open'))->methods(['GET']);
        $routes->add('granted', '/document/{slug}/edit')->controller($controller('granted'))->methods(['POST']);
        $routes->add('public_attribute', '/subscribe')->controller($controller('publicAttribute'))->methods(['POST']);
        $routes->add('members', '/members')->controller($controller('open'))->methods(['GET']);
        // A catch-all page: the static routes above come first.
        $routes->add('page', '/{slug}')->controller($controller('open'))->methods(['GET']);
    }
}
