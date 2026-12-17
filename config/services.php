<?php

declare(strict_types=1);

use MarilenaRM\SecurityAuditBundle\Audit\AccessControlRules;
use MarilenaRM\SecurityAuditBundle\Audit\Auditor;
use MarilenaRM\SecurityAuditBundle\Audit\ControllerInspector;
use MarilenaRM\SecurityAuditBundle\Audit\ProbeFactory;
use MarilenaRM\SecurityAuditBundle\Command\SecurityAuditCommand;
use MarilenaRM\SecurityAuditBundle\DependencyInjection\Compiler\AccessControlRulesPass;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Contracts\HttpClient\HttpClientInterface;

use function Symfony\Component\DependencyInjection\Loader\Configurator\param;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

return static function (ContainerConfigurator $container): void {
    $services = $container->services();

    // Its argument is set by AccessControlRulesPass.
    $services->set(AccessControlRulesPass::SERVICE_ID, AccessControlRules::class)
        ->args([[]]);

    $services->set('marilena_rm_security_audit.probe_factory', ProbeFactory::class);

    $services->set('marilena_rm_security_audit.controller_inspector', ControllerInspector::class)
        ->args([param('marilena_rm_security_audit.access_check_methods')]);

    $services->set(AccessControlRulesPass::AUDITOR_ID, Auditor::class)
        ->args([
            service('router'),
            service('security.firewall.map'),
            service(AccessControlRulesPass::SERVICE_ID),
            service('marilena_rm_security_audit.probe_factory'),
            service('marilena_rm_security_audit.controller_inspector'),
        ]);

    // Not the application's http_client: its default options may carry credentials, and probes must be anonymous.
    $services->set('marilena_rm_security_audit.http_client', HttpClientInterface::class)
        ->factory([HttpClient::class, 'create']);

    $services->set('marilena_rm_security_audit.command', SecurityAuditCommand::class)
        ->args([
            service(AccessControlRulesPass::AUDITOR_ID)->nullOnInvalid(),
            service('marilena_rm_security_audit.http_client'),
        ])
        ->tag('console.command');
};
