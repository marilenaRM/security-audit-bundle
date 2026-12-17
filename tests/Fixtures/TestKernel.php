<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Fixtures;

use MarilenaRM\SecurityAuditBundle\MarilenaRMSecurityAuditBundle;
use MarilenaRM\SecurityAuditBundle\Tests\Fixtures\Controller\AppController;
use MarilenaRM\SecurityAuditBundle\Tests\Fixtures\Controller\CommentController;
use MarilenaRM\SecurityAuditBundle\Tests\Fixtures\Controller\InvokableController;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * An application with one route per audit outcome.
 */
final class TestKernel extends Kernel
{
    use MicroKernelTrait;

    /**
     * @param bool $withSecurity false leaves SecurityBundle out of the application
     */
    public function __construct(private readonly bool $withSecurity = true)
    {
        parent::__construct('test', false);
    }

    /**
     * #[IsGranted] accepts a `methods` argument since Symfony 7.4.
     */
    public static function supportsIsGrantedMethods(): bool
    {
        return property_exists(IsGranted::class, 'methods');
    }

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        if ($this->withSecurity) {
            yield new SecurityBundle();
        }
        yield new MarilenaRMSecurityAuditBundle();
    }

    public function getProjectDir(): string
    {
        return __DIR__;
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir().'/security-audit-bundle-tests/'.($this->withSecurity ? 'secured' : 'unsecured').'/cache';
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir().'/security-audit-bundle-tests/log';
    }

    protected function build(ContainerBuilder $container): void
    {
        // The bundle's own client would reach the network: answer as a running TestKernel application would.
        $container->addCompilerPass(new class implements CompilerPassInterface {
            public function process(ContainerBuilder $container): void
            {
                if ($container->hasDefinition('marilena_rm_security_audit.http_client')) {
                    $container->register(RunningApplication::class, RunningApplication::class)->setPublic(true);
                    $container->setDefinition('marilena_rm_security_audit.http_client', new Definition(MockHttpClient::class, [new Reference(RunningApplication::class)]));
                }
            }
        });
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
            // Probes use the CLI host, localhost: the audit must not trip over trusted_hosts.
            'trusted_hosts' => ['^app\.example\.com$'],
        ]);

        if (!$this->withSecurity) {
            return;
        }

        $container->extension('security', [
            'providers' => ['users' => ['memory' => ['users' => []]]],
            'firewalls' => [
                'assets' => ['pattern' => '^/assets/', 'security' => false],
                'main' => ['lazy' => true, 'provider' => 'users'],
            ],
            'access_control' => [
                ['path' => '^/admin', 'roles' => 'ROLE_ADMIN'],
                // Dead: route placeholders are not replaced in access_control paths.
                ['path' => '^/{_locale}/account', 'roles' => 'ROLE_USER'],
                // Conditional: probes come from a public IP address.
                ['path' => '^/internal', 'ips' => ['10.0.0.0/8'], 'roles' => 'PUBLIC_ACCESS'],
                ['route' => 'report', 'roles' => 'PUBLIC_ACCESS'],
                // Only exercised by the DELETE probe of a route without method restriction.
                ['path' => '^/contact', 'methods' => ['DELETE'], 'roles' => 'ROLE_ADMIN'],
                ['path' => '^/', 'roles' => 'PUBLIC_ACCESS'],
            ],
        ]);
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->add('admin_dashboard', '/admin')->controller([AppController::class, 'adminDashboard'])->methods(['GET']);
        $routes->add('admin_users', '/admin/users')->controller(InvokableController::class)->methods(['GET']);
        $routes->add('account', '/{_locale}/account')->controller([AppController::class, 'account'])->methods(['GET'])->requirements(['_locale' => 'en|fr']);
        $routes->add('account_delete', '/{_locale}/account/delete')->controller([AppController::class, 'deleteAccount'])->methods(['POST'])->requirements(['_locale' => 'en|fr']);
        $routes->add('profile_edit', '/{_locale}/profile')->controller([AppController::class, 'editProfile'])->methods(['GET', 'POST'])->defaults(['_locale' => 'en']);
        $routes->add('report', '/report')->controller([AppController::class, 'report'])->methods(['GET']);
        $routes->add('contact', '/contact')->controller([AppController::class, 'contact']);
        $routes->add('asset', '/assets/{file}')->controller([AppController::class, 'asset'])->methods(['GET']);
        $routes->add('item', '/item/{id}')->controller([AppController::class, 'item'])->methods(['GET'])->requirements(['id' => '\d+']);
        $routes->add('legacy_code', '/legacy/{code}')->controller([AppController::class, 'item'])->methods(['GET'])->requirements(['code' => '[A-Z]{5}']);
        if (self::supportsIsGrantedMethods()) {
            $routes->add('comment', '/comment')->controller(CommentController::class)->methods(['GET', 'POST']);
        }
        $routes->add('service_controller', '/service')->controller('app.some_controller::run')->methods(['GET']);
    }
}
