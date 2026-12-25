<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Unit;

use MarilenaRM\SecurityAuditBundle\Audit\AccessControlRule;
use MarilenaRM\SecurityAuditBundle\Audit\Probe;
use MarilenaRM\SecurityAuditBundle\Audit\ProbeFactory;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\RequestContext;
use Symfony\Component\Routing\Route;

final class ProbeFactoryTest extends TestCase
{
    public function testATrailingDefaultParameterIsKeptInThePath(): void
    {
        $probe = $this->probes(new Route('/{_locale}', ['_locale' => 'en'], methods: ['GET']))[0];

        self::assertSame('http://localhost/en', $probe->request?->getUri());
    }

    public function testValuesFitTheRequirements(): void
    {
        $route = new Route('/{_locale}/item/{id}/{slug}', requirements: ['_locale' => 'fr|de', 'id' => '\d+', 'slug' => '[a-z]+-[a-z]+'], methods: ['GET']);

        self::assertSame('http://localhost/fr/item/1/a-b', $this->probes($route)[0]->request?->getUri());
    }

    public function testHostVariablesAndSchemesAreApplied(): void
    {
        $route = new Route('/dashboard', host: '{tenant}.example.com', schemes: ['https'], methods: ['GET']);

        self::assertSame('https://1.example.com/dashboard', $this->probes($route)[0]->request?->getUri());
    }

    public function testTheProbeCarriesWhatTheRouterListenerSets(): void
    {
        $request = $this->probes(new Route('/item/{id}', ['_controller' => 'App::item'], methods: ['GET']), 'item')[0]->request;

        self::assertNotNull($request);
        self::assertSame('item', $request->attributes->get('_route'));
        self::assertSame(['id' => '1'], $request->attributes->get('_route_params'));
        self::assertSame('App::item', $request->attributes->get('_controller'));
        self::assertSame(ProbeFactory::CLIENT_IP, $request->getClientIp());
    }

    public function testMethods(): void
    {
        $methods = static fn (array $probes): array => array_map(static fn (Probe $probe): string => $probe->method.($probe->anyMethod ? '*' : ''), $probes);

        self::assertSame(['GET*', 'POST*', 'PUT*', 'PATCH*', 'DELETE*'], $methods($this->probes(new Route('/any'))));
        self::assertSame(['GET'], $methods($this->probes(new Route('/get', methods: ['GET', 'HEAD']))));
        self::assertSame(['HEAD'], $methods($this->probes(new Route('/head', methods: ['HEAD']))));
        self::assertSame(['PUT', 'DELETE'], $methods($this->probes(new Route('/write', methods: ['PUT', 'DELETE']))));
    }

    public function testAlternativesChangeOneParameterAtATime(): void
    {
        $route = new Route('/{_locale}/item/{id}', requirements: ['_locale' => 'fr|de', 'id' => '\d+|new'], methods: ['GET']);
        $urls = array_map(static fn (Request $request): string => $request->getPathInfo(), $this->probes($route)[0]->alternatives);

        self::assertSame(['/de/item/1', '/fr/item/new'], $urls);
        self::assertSame([], $this->probes(new Route('/item', methods: ['GET']))[0]->alternatives);
    }

    public function testRequestsForARuleUseItsOwnWords(): void
    {
        $route = new Route('/{_locale}/{section}', requirements: ['_locale' => '[a-z]{2}'], methods: ['GET']);
        $requests = (new ProbeFactory())->createForRule('route', $route, new RequestContext(), new AccessControlRule(0, null, 'rule', [], null, false, '^/(es|pt)/shop'));
        $urls = array_map(static fn (Request $request): string => $request->getPathInfo(), $requests);

        self::assertSame(['/es/shop', '/pt/shop'], $urls);
    }

    public function testAnUnsatisfiableRequirementIsReported(): void
    {
        $probes = $this->probes(new Route('/legacy/{code}', requirements: ['code' => '[A-Z]{5}'], methods: ['GET']));

        self::assertNull($probes[0]->request);
        self::assertSame('no probe value for {code} matches its requirement "[A-Z]{5}"', $probes[0]->unresolvedReason);
    }

    /**
     * @return list<Probe>
     */
    private function probes(Route $route, string $name = 'route'): array
    {
        return (new ProbeFactory())->create($name, $route, new RequestContext());
    }
}
