<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

use Symfony\Bundle\SecurityBundle\Security\FirewallMap;
use Symfony\Component\Routing\RouterInterface;

/**
 * Sends a probe request for every route through the application's compiled firewall map and
 * access_control rules, and reports what stands between an anonymous client and each route.
 *
 * No matching is reimplemented: the firewall map and the rules' own request matchers decide.
 */
final class Auditor
{
    private const MUTATING_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];

    public function __construct(
        private readonly RouterInterface $router,
        private readonly FirewallMap $firewallMap,
        private readonly AccessControlRules $accessControl,
        private readonly ProbeFactory $probeFactory,
        private readonly ControllerInspector $controllerInspector,
    ) {
    }

    public function audit(): AuditReport
    {
        $hits = [];
        foreach ($this->accessControl->rules as $rule) {
            $hits[$rule->index] = 0;
        }

        $routes = [];
        $findings = [];
        $collection = $this->router->getRouteCollection();
        foreach ($collection->all() as $name => $route) {
            $controller = $route->getDefault('_controller');
            $controllerAccess = $this->controllerInspector->inspect($controller);
            $controllerLabel = ControllerInspector::name($controller) ?? (null === $controller ? null : get_debug_type($controller));

            foreach ($this->probeFactory->create($name, $route, $this->router->getContext()) as $probe) {
                if (null === $probe->request) {
                    $access = new RouteAccess($name, $probe->method, $probe->anyMethod, $route->getPath(), null, $controllerLabel, null, false, null, $controllerAccess, Verdict::Unresolved, $probe->unresolvedReason);
                } else {
                    $firewall = $this->firewallMap->getFirewallConfig($probe->request);
                    $securityEnabled = null !== $firewall && $firewall->isSecurityEnabled();
                    // access_control is enforced by the firewall's access listener: outside a secured firewall it does not apply.
                    $rule = $securityEnabled ? $this->accessControl->match($probe->request) : null;
                    if (null !== $rule) {
                        ++$hits[$rule->index];
                    }
                    $verdict = self::verdict($securityEnabled, $rule, $controllerAccess->isGrantedFor($probe->method), $controllerAccess);
                    $access = new RouteAccess(
                        $name, $probe->method, $probe->anyMethod, $route->getPath(), $probe->request->getUri(), $controllerLabel,
                        $firewall?->getName(), $securityEnabled, $rule, $controllerAccess, $verdict,
                        Verdict::Unresolved === $verdict ? self::unresolvedReason($rule, $controllerLabel) : null,
                    );
                }

                $routes[] = $access;
                if (null !== $finding = self::routeFinding($access)) {
                    $key = $finding->fingerprint();
                    if (!isset($findings[$key]) || $finding->severity->rank() > $findings[$key]->severity->rank()) {
                        $findings[$key] = $finding;
                    }
                }
            }
        }

        foreach ($this->accessControl->rules as $rule) {
            if (0 === $hits[$rule->index]) {
                $finding = self::deadRuleFinding($rule);
                $findings[$finding->fingerprint()] = $finding;
            }
        }

        $findings = array_values($findings);
        usort($findings, static fn (Finding $a, Finding $b): int => [$b->severity->rank(), $a->check, $a->subject] <=> [$a->severity->rank(), $b->check, $b->subject]);

        return new AuditReport(\count($collection), $this->accessControl->rules, $hits, $routes, $findings);
    }

    /**
     * @param list<string> $isGranted the controller's #[IsGranted] attributes that apply to the probe's method
     */
    private static function verdict(bool $securityEnabled, ?AccessControlRule $rule, array $isGranted, ControllerAccess $controller): Verdict
    {
        if (!$securityEnabled) {
            if ([] !== $isGranted) {
                return Verdict::Inconsistent;
            }
        } elseif ([] !== $isGranted || (null !== $rule && !$rule->isPublic() && !$rule->hasExpression())) {
            return Verdict::Protected;
        } elseif (null !== $rule && $rule->hasExpression()) {
            return Verdict::Unresolved;
        }

        if (!$controller->isResolved()) {
            return Verdict::Unresolved;
        }

        return [] !== $controller->bodyChecks ? Verdict::BodyCheckOnly : Verdict::Public;
    }

    private static function unresolvedReason(?AccessControlRule $rule, ?string $controllerLabel): string
    {
        if (null !== $rule && $rule->hasExpression()) {
            return \sprintf('access_control #%d grants access through an allow_if expression, which the audit cannot evaluate', $rule->index);
        }

        return \sprintf('controller "%s" cannot be read without the container', $controllerLabel ?? 'none');
    }

    private static function routeFinding(RouteAccess $access): ?Finding
    {
        $where = match (true) {
            null === $access->probeUrl => 'not probed',
            $access->securityEnabled => \sprintf('firewall "%s"', $access->firewall),
            default => 'no firewall with security enabled',
        };
        $target = \sprintf('%s %s (%s)', $access->anyMethod ? 'ANY' : $access->method, $access->path, $where);
        $method = $access->anyMethod ? null : $access->method;

        return match ($access->verdict) {
            Verdict::Protected => null,
            Verdict::Public => match (true) {
                !$access->anyMethod && \in_array($access->method, self::MUTATING_METHODS, true) => new Finding(Finding::PUBLIC_MUTATION, Severity::High, $access->route, $method,
                    \sprintf('%s modifies state and is reachable anonymously: no access_control rule, #[IsGranted] or access check in the controller protects it.', $target)),
                $access->anyMethod && \in_array($access->method, self::MUTATING_METHODS, true) => new Finding(Finding::PUBLIC_ROUTE, Severity::Medium, $access->route, $method,
                    \sprintf('%s is reachable anonymously and accepts every method, %s included. Restrict its methods or protect it.', $target, $access->method)),
                default => new Finding(Finding::PUBLIC_ROUTE, Severity::Low, $access->route, $method,
                    \sprintf('%s is reachable anonymously. Expected for a login or landing page; otherwise protect it.', $target)),
            },
            Verdict::BodyCheckOnly => new Finding(Finding::BODY_CHECK_ONLY, Severity::Info, $access->route, $method,
                \sprintf('%s is protected only by %s() called in the controller body, which this audit cannot verify.', $target, implode('(), ', $access->controllerAccess->bodyChecks))),
            Verdict::Inconsistent => new Finding(Finding::INCONSISTENT, Severity::Low, $access->route, $method,
                \sprintf('%s has #[IsGranted(%s)] but no security token can exist there, so access is always denied.', $target, implode(', ', $access->controllerAccess->isGrantedFor($access->method)))),
            Verdict::Unresolved => new Finding(Finding::UNRESOLVED, Severity::Info, $access->route, $method,
                \sprintf('%s could not be audited: %s. Check it by hand.', $target, $access->unresolvedReason)),
        };
    }

    private static function deadRuleFinding(AccessControlRule $rule): Finding
    {
        $roles = implode(', ', $rule->describeAttributes()) ?: 'no roles';
        if ($rule->conditional) {
            return new Finding(Finding::DEAD_ACCESS_CONTROL, Severity::Info, $rule->description, null,
                \sprintf('access_control #%d (%s → %s) matched no route probe, but it depends on the client IP, the port or a custom request matcher, which probes do not reproduce. Check it by hand.', $rule->index, $rule->description, $roles));
        }

        return new Finding(Finding::DEAD_ACCESS_CONTROL, Severity::Medium, $rule->description, null,
            \sprintf('access_control #%d (%s → %s) matches no route covered by a secured firewall: it protects nothing. Either an earlier rule shadows it, or its path is wrong; a route placeholder like {_locale} is a common cause, as paths are regular expressions.', $rule->index, $rule->description, $roles));
    }
}
