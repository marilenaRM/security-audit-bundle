<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\Route;

/**
 * Builds the requests an anonymous client would send to a route.
 *
 * URLs are built from the route path, not with the URL generator: the generator drops trailing
 * parameters equal to their default (`/{_locale}` becomes `/`), which would probe another URL than
 * the one the route serves.
 */
final class ProbeFactory
{
    /**
     * Not a loopback address: a rule like `ips: [127.0.0.1]` must not make a route look public.
     * 203.0.113.0/24 is reserved for documentation (RFC 5737).
     */
    public const CLIENT_IP = '203.0.113.10';

    private const ANY_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
    private const CANDIDATES = ['1', 'en', 'x', 'abc', '2024-01-01', 'a-b', '1.0'];

    /**
     * @return list<Probe> one probe per method; a route without a method restriction gets one per common method,
     *                     so that access_control rules restricted to a method are exercised too
     */
    public function create(string $name, Route $route, RequestContext $context): array
    {
        $methods = $route->getMethods();
        $anyMethod = [] === $methods;
        if ($anyMethod) {
            $methods = self::ANY_METHODS;
        } elseif (\in_array('GET', $methods, true)) {
            // HEAD is served by the GET route; probing it again adds nothing.
            $methods = array_values(array_diff($methods, ['HEAD']));
        }

        $values = [];
        foreach ($route->compile()->getVariables() as $variable) {
            if (null === $value = $this->valueFor($route, $variable)) {
                $reason = \sprintf('no probe value for {%s} matches its requirement "%s"', $variable, $route->getRequirement($variable) ?? '');

                return array_map(static fn (string $method): Probe => new Probe($method, $anyMethod, null, $reason), $methods);
            }
            $values[$variable] = $value;
        }

        $replacements = [];
        foreach ($values as $variable => $value) {
            $replacements['{'.$variable.'}'] = rawurlencode($value);
        }

        $scheme = $route->getSchemes()[0] ?? $context->getScheme();
        $host = '' !== $route->getHost() ? strtr($route->getHost(), $replacements) : ($context->getHost() ?: 'localhost');
        $url = \sprintf('%s://%s%s%s', $scheme, $host, rtrim($context->getBaseUrl(), '/'), strtr($route->getPath(), $replacements));

        $probes = [];
        foreach ($methods as $method) {
            $request = Request::create($url, $method, server: ['REMOTE_ADDR' => self::CLIENT_IP]);
            // What the router listener sets before the firewall runs: access_control rules may match on `_route`.
            $request->attributes->add($route->getDefaults());
            $request->attributes->add($values);
            $request->attributes->set('_route', $name);
            $request->attributes->set('_route_params', $values);
            $probes[] = new Probe($method, $anyMethod, $request);
        }

        return $probes;
    }

    private function valueFor(Route $route, string $variable): ?string
    {
        $requirement = $route->getRequirement($variable);
        $fits = static fn (string $candidate): bool => null === $requirement || 1 === preg_match('#^(?:'.$requirement.')$#Du', $candidate);

        $default = $route->getDefault($variable);
        if (\is_scalar($default) && '' !== (string) $default && $fits((string) $default)) {
            return (string) $default;
        }

        foreach (self::CANDIDATES as $candidate) {
            if ($fits($candidate)) {
                return $candidate;
            }
        }

        // A plain alternation such as "en|fr|de": its first branch is a literal value.
        $first = explode('|', trim($requirement ?? '', '()'))[0];

        return '' !== $first && $fits($first) ? $first : null;
    }
}
