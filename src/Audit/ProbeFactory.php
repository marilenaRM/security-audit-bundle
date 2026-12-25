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

    private const MAX_COMBINATIONS = 100;

    /**
     * @return list<Probe> one probe per method; a route without a method restriction gets one per common method,
     *                     so that access_control rules restricted to a method are exercised too
     */
    public function create(string $name, Route $route, RequestContext $context): array
    {
        $methods = $this->methods($route);
        $anyMethod = [] === $route->getMethods();

        $candidates = [];
        foreach ($route->compile()->getVariables() as $variable) {
            if ([] === $candidates[$variable] = $this->valuesFor($route, $variable)) {
                $reason = \sprintf('no probe value for {%s} matches its requirement "%s"', $variable, $route->getRequirement($variable) ?? '');

                return array_map(static fn (string $method): Probe => new Probe($method, $anyMethod, null, $reason), $methods);
            }
        }

        // The first value of every parameter, then one parameter changed at a time.
        $first = array_map(static fn (array $values): string => $values[0], $candidates);
        $others = [];
        foreach ($candidates as $variable => $values) {
            foreach (\array_slice($values, 1) as $value) {
                $others[] = [$variable => $value] + $first;
            }
        }

        return array_map(fn (string $method): Probe => new Probe(
            $method,
            $anyMethod,
            $this->request($name, $route, $context, $method, $first),
            alternatives: array_map(fn (array $values): Request => $this->request($name, $route, $context, $method, $values), $others),
        ), $methods);
    }

    /**
     * Requests whose parameters are taken from a rule's own words, to tell a rule that covers a few values of a
     * parameter, such as `^/(es|pt)/shop` for `/{_locale}/shop`, from one that matches nothing.
     *
     * @return list<Request> only those whose path the rule matches; its other conditions remain to be checked
     */
    public function createForRule(string $name, Route $route, RequestContext $context, AccessControlRule $rule): array
    {
        $words = $rule->pathWords();
        if ([] === $words || [] === $route->compile()->getVariables()) {
            return [];
        }

        $combinations = [[]];
        foreach ($route->compile()->getVariables() as $variable) {
            $values = array_values(array_unique([...array_filter($words, fn (string $word): bool => $this->fits($route, $variable, $word)), ...\array_slice($this->valuesFor($route, $variable), 0, 1)]));
            $next = [];
            foreach ($combinations as $combination) {
                foreach ($values as $value) {
                    $next[] = $combination + [$variable => $value];
                }
            }
            $combinations = \array_slice($next, 0, self::MAX_COMBINATIONS);
        }

        $requests = [];
        foreach ($combinations as $values) {
            // Compared before a request is built: an application may have thousands of routes and many rules.
            // Same delimiters as Symfony's PathRequestMatcher.
            if (1 !== preg_match('{'.$rule->path.'}', rawurldecode($this->path($route, $context, $values)))) {
                continue;
            }
            foreach ($this->methods($route) as $method) {
                $requests[] = $this->request($name, $route, $context, $method, $values);
            }
        }

        return $requests;
    }

    /**
     * @return list<string>
     */
    private function methods(Route $route): array
    {
        $methods = $route->getMethods();

        return match (true) {
            [] === $methods => self::ANY_METHODS,
            // HEAD is served by the GET route; probing it again adds nothing.
            \in_array('GET', $methods, true) => array_values(array_diff($methods, ['HEAD'])),
            default => $methods,
        };
    }

    /**
     * @param array<string, string> $values
     */
    private function path(Route $route, RequestContext $context, array $values): string
    {
        return rtrim($context->getBaseUrl(), '/').strtr($route->getPath(), self::replacements($values));
    }

    /**
     * @param array<string, string> $values
     *
     * @return array<string, string>
     */
    private static function replacements(array $values): array
    {
        $replacements = [];
        foreach ($values as $variable => $value) {
            $replacements['{'.$variable.'}'] = rawurlencode($value);
        }

        return $replacements;
    }

    /**
     * @param array<string, string> $values
     */
    private function request(string $name, Route $route, RequestContext $context, string $method, array $values): Request
    {
        $scheme = $route->getSchemes()[0] ?? $context->getScheme();
        $host = '' !== $route->getHost() ? strtr($route->getHost(), self::replacements($values)) : ($context->getHost() ?: 'localhost');
        $url = \sprintf('%s://%s%s', $scheme, $host, $this->path($route, $context, $values));

        $request = Request::create($url, $method, server: ['REMOTE_ADDR' => self::CLIENT_IP]);
        // What the router listener sets before the firewall runs: access_control rules may match on `_route`.
        $request->attributes->add($route->getDefaults());
        $request->attributes->add($values);
        $request->attributes->set('_route', $name);
        $request->attributes->set('_route_params', $values);

        return $request;
    }

    /**
     * @return list<string> every known value the parameter accepts, the most natural one first
     */
    private function valuesFor(Route $route, string $variable): array
    {
        $values = self::CANDIDATES;
        $default = $route->getDefault($variable);
        if (\is_scalar($default) && '' !== (string) $default) {
            array_unshift($values, (string) $default);
        }
        // A plain alternation such as "en|fr|de": its branches are literal values.
        array_push($values, ...explode('|', trim($route->getRequirement($variable) ?? '', '()')));

        return array_values(array_unique(array_filter($values, fn (string $value): bool => '' !== $value && $this->fits($route, $variable, $value))));
    }

    private function fits(Route $route, string $variable, string $value): bool
    {
        $requirement = $route->getRequirement($variable);

        return null === $requirement || 1 === preg_match('#^(?:'.$requirement.')$#Du', $value);
    }
}
