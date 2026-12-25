<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\DependencyInjection\Compiler;

use MarilenaRM\SecurityAuditBundle\Audit\AccessControlRule;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpFoundation\ChainRequestMatcher;
use Symfony\Component\HttpFoundation\RequestMatcher\AttributesRequestMatcher;
use Symfony\Component\HttpFoundation\RequestMatcher\HostRequestMatcher;
use Symfony\Component\HttpFoundation\RequestMatcher\IpsRequestMatcher;
use Symfony\Component\HttpFoundation\RequestMatcher\MethodRequestMatcher;
use Symfony\Component\HttpFoundation\RequestMatcher\PathRequestMatcher;
use Symfony\Component\HttpFoundation\RequestMatcher\PortRequestMatcher;

/**
 * Copies the access_control rules SecurityBundle registered on `security.access_map` into the audit's
 * own service, with a readable description of each matcher: the access map keeps them private.
 */
final class AccessControlRulesPass implements CompilerPassInterface
{
    public const SERVICE_ID = 'marilena_rm_security_audit.access_control_rules';
    public const AUDITOR_ID = 'marilena_rm_security_audit.auditor';

    private const DESCRIBED = [
        PathRequestMatcher::class => 'path',
        HostRequestMatcher::class => 'host',
        MethodRequestMatcher::class => 'methods',
        IpsRequestMatcher::class => 'ips',
        PortRequestMatcher::class => 'port',
        AttributesRequestMatcher::class => 'attributes',
    ];

    public function process(ContainerBuilder $container): void
    {
        if (!$container->hasDefinition(self::SERVICE_ID)) {
            return;
        }
        if (!$container->hasDefinition('security.access_map') || !$container->has('security.firewall.map')) {
            // SecurityBundle is not enabled: there is nothing to audit, and the command says so.
            $container->removeDefinition(self::AUDITOR_ID);

            return;
        }

        $rules = [];
        foreach ($container->getDefinition('security.access_map')->getMethodCalls() as [$method, $arguments]) {
            if ('add' !== $method) {
                continue;
            }
            [$matcher, $attributes, $channel] = $arguments + [null, [], null];
            [$description, $conditional, $path] = $this->describe($container, $matcher);

            $rules[] = new Definition(AccessControlRule::class, [\count($rules), $matcher, $description, $attributes, $channel, $conditional, $path]);
        }

        $container->getDefinition(self::SERVICE_ID)->setArgument(0, $rules);
    }

    /**
     * @return array{0: string, 1: bool, 2: ?string} the description, whether a probe cannot reproduce the rule's conditions, and the path pattern
     */
    private function describe(ContainerBuilder $container, mixed $matcher): array
    {
        if (!$matcher instanceof Reference) {
            return ['any request', false, null];
        }

        $definition = $container->findDefinition((string) $matcher);
        if (ChainRequestMatcher::class !== $definition->getClass()) {
            return [\sprintf('request_matcher: %s', $matcher), true, null];
        }

        $parts = [];
        $conditional = false;
        $path = null;
        foreach ($definition->getArgument(0) as $child) {
            $childDefinition = $container->findDefinition((string) $child);
            $class = $childDefinition->getClass();
            $value = $childDefinition->getArgument(0);
            if (PathRequestMatcher::class === $class) {
                $path = $value;
            }
            $parts[] = \sprintf('%s=%s', self::DESCRIBED[$class] ?? $class, \is_array($value) ? json_encode($value, \JSON_UNESCAPED_SLASHES) : $value);

            // Probes reproduce the path, host, method and the route attributes; not the client IP, the port or a custom matcher.
            $conditional = $conditional || !\in_array($class, [PathRequestMatcher::class, HostRequestMatcher::class, MethodRequestMatcher::class, AttributesRequestMatcher::class], true);
        }

        return [[] === $parts ? 'any request' : implode(' ', $parts), $conditional, $path];
    }
}
