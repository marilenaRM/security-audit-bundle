<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Functional;

use MarilenaRM\SecurityAuditBundle\Tests\Fixtures\ParameterKernel;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\Request;

/**
 * Routes whose protection depends on the value of a parameter, and rules that only cover some values.
 */
final class ParameterDependentAccessTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $report;

    protected function setUp(): void
    {
        (new Filesystem())->remove(sys_get_temp_dir().'/security-audit-bundle-tests');
        $kernel = new ParameterKernel();
        $tester = new CommandTester((new Application($kernel))->find('security:audit'));
        $tester->execute(['--format' => 'json']);
        $kernel->shutdown();
        $this->report = json_decode($tester->getDisplay(), true, flags: \JSON_THROW_ON_ERROR);
    }

    public function testARuleNarrowerThanTheRouteDoesNotProtectIt(): void
    {
        $findings = array_column($this->report['findings'], null, 'fingerprint');

        self::assertSame('medium', $findings['partially_protected|document|GET']['severity'] ?? null);
        self::assertStringContainsString('access_control #0 covers /document/1, but /document/en is reachable anonymously', $findings['partially_protected|document|GET']['message']);
        self::assertSame('high', $findings['partially_protected|document_delete|DELETE']['severity'] ?? null, 'a mutation');
        self::assertSame('medium', $findings['partially_protected|panel|GET']['severity'] ?? null, 'the first value tried is the public one');
    }

    public function testIsGrantedPublicAccessIsNotAProtection(): void
    {
        self::assertSame('high', array_column($this->report['findings'], 'severity', 'fingerprint')['public_mutation|public_attribute|POST'] ?? null);
    }

    public function testARuleThatCoversSomeValuesIsNotDead(): void
    {
        $dead = array_filter(array_column($this->report['findings'], 'fingerprint'), static fn (string $fingerprint): bool => str_starts_with($fingerprint, 'dead_access_control'));

        self::assertSame(['dead_access_control|path=^/backoffice/users|*'], array_values($dead));
    }

    public function testRoutesProtectedOrPublicForEveryValueKeepTheirVerdict(): void
    {
        $verdicts = array_column($this->report['matrix'], 'verdict', 'route');

        self::assertSame('protected', $verdicts['invoice']);
        self::assertSame('protected', $verdicts['granted'], '#[IsGranted] covers every value');
        self::assertSame('public', $verdicts['page'], '/members is served by another route: the catch-all page is not partially protected');
    }

    /**
     * @return iterable<string, array{string, string, int}>
     */
    public static function answers(): iterable
    {
        yield 'document, covered value' => ['GET', '/document/1', 401];
        yield 'document, other value' => ['GET', '/document/en', 200];
        yield 'panel, covered value' => ['GET', '/en/panel', 401];
        yield 'panel, other value' => ['GET', '/1/panel', 200];
        yield 'shop, covered value' => ['GET', '/es/shop', 401];
        yield 'public attribute' => ['POST', '/subscribe', 200];
        yield 'granted' => ['POST', '/document/abc/edit', 401];
    }

    /**
     * What the audit claims above is what Symfony does.
     */
    #[DataProvider('answers')]
    public function testTheApplicationAnswersAsAudited(string $method, string $path, int $status): void
    {
        $kernel = new ParameterKernel();
        $response = $kernel->handle(Request::create($path, $method));
        $kernel->shutdown();

        self::assertSame($status, $response->getStatusCode());
    }
}
