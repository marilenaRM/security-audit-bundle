<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Functional;

use MarilenaRM\SecurityAuditBundle\Tests\Fixtures\RunningApplication;
use MarilenaRM\SecurityAuditBundle\Tests\Fixtures\TestKernel;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\Request;

final class SecurityAuditCommandTest extends TestCase
{
    private const EXPECTED_FINDINGS = [
        'public_mutation|account_delete|POST' => 'high',
        'dead_access_control|path=^/{_locale}/account|*' => 'medium',
        'public_route|contact|*' => 'medium',
        'inconsistent|asset|GET' => 'low',
        'public_route|account|GET' => 'low',
        'public_route|item|GET' => 'low',
        'body_check_only|report|GET' => 'info',
        'dead_access_control|path=^/internal ips=["10.0.0.0/8"]|*' => 'info',
        'unresolved|legacy_code|GET' => 'info',
        'unresolved|service_controller|GET' => 'info',
    ];

    private string $baseline;

    protected function setUp(): void
    {
        (new Filesystem())->remove(sys_get_temp_dir().'/security-audit-bundle-tests');
        $this->baseline = sys_get_temp_dir().'/security-audit-bundle-tests/baseline.json';
    }

    protected function tearDown(): void
    {
        // Booting the kernel sets trusted hosts for the whole process.
        Request::setTrustedHosts([]);
    }

    public function testItReportsOneFindingPerAuditOutcome(): void
    {
        $tester = $this->runCommand(['--format' => 'json']);
        $report = json_decode($tester->getDisplay(), true, flags: \JSON_THROW_ON_ERROR);

        $findings = array_column($report['findings'], 'severity', 'fingerprint');
        self::assertSame(self::expectedFindings(), $findings);
        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertSame(['{^app\.example\.com$}i'], Request::getTrustedHosts(), 'trusted hosts are restored after the audit');
    }

    public function testItAttributesEveryProbeToTheRuleItHits(): void
    {
        $report = json_decode($this->runCommand(['--format' => 'json'])->getDisplay(), true, flags: \JSON_THROW_ON_ERROR);

        $comment = TestKernel::supportsIsGrantedMethods();
        self::assertSame([2, 0, 0, 1, 1, $comment ? 12 : 10], array_column($report['access_control'], 'probes'));
        self::assertSame([false, false, true, false, false, false], array_column($report['access_control'], 'conditional'));

        $verdicts = [];
        foreach ($report['matrix'] as $row) {
            $verdicts[$row['route'].' '.$row['method']] = $row['verdict'];
        }
        self::assertSame('protected', $verdicts['admin_users GET'], 'class-level #[IsGranted] on an invokable controller');
        self::assertSame('protected', $verdicts['profile_edit POST'], 'method-level #[IsGranted]');
        self::assertSame('public', $verdicts['contact POST'], 'a route without methods is probed with POST too');
        self::assertSame('protected', $verdicts['contact DELETE'], 'and with DELETE, which a method-specific rule protects');
        if ($comment) {
            self::assertSame('public', $verdicts['comment GET'], '#[IsGranted] restricted to POST does not protect GET');
            self::assertSame('protected', $verdicts['comment POST']);
        }
    }

    public function testTheTextReportListsFindingsBySeverity(): void
    {
        $tester = $this->runCommand(['--show-routes' => true]);
        $display = $tester->getDisplay();

        self::assertStringContainsString(TestKernel::supportsIsGrantedMethods() ? '12 routes, 18 probes, 6 access_control rules.' : '11 routes, 16 probes, 6 access_control rules.', $display);
        self::assertStringContainsString('[HIGH] public_mutation account_delete POST', $display);
        self::assertStringContainsString('matches no route', $display);
        self::assertLessThan(strpos($display, '[INFO]'), strpos($display, '[HIGH]'));
        self::assertSame(Command::FAILURE, $tester->getStatusCode());
    }

    public function testFailOnRaisesTheThreshold(): void
    {
        self::assertSame(Command::FAILURE, $this->runCommand(['--fail-on' => 'high'])->getStatusCode());
    }

    public function testABaselineAcceptsReviewedFindings(): void
    {
        self::assertSame(Command::SUCCESS, $this->runCommand(['--generate-baseline' => $this->baseline])->getStatusCode());
        self::assertCount(\count(self::expectedFindings()), json_decode((string) file_get_contents($this->baseline), true, flags: \JSON_THROW_ON_ERROR));

        $tester = $this->runCommand(['--baseline' => $this->baseline, '--fail-on' => 'info']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString(\sprintf('Findings (0 new, %d baselined)', \count(self::expectedFindings())), $tester->getDisplay());
    }

    public function testInvalidOptionsAreRejected(): void
    {
        self::assertSame(Command::INVALID, $this->runCommand(['--format' => 'xml'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->runCommand(['--fail-on' => 'critical'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->runCommand(['--probe' => 'localhost:8000'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->runCommand(['--probe' => 'http://user:secret@app.test'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->runCommand(['--probe' => 'http://app.test/?debug=1'])->getStatusCode());
        self::assertSame(Command::INVALID, $this->runCommand(['--probe' => 'http://localhost', '--probe-login-pattern' => '/login'])->getStatusCode());
    }

    public function testProbeConfirmsOrCorrectsFindingsWithTheRunningApplication(): void
    {
        $kernel = new TestKernel();
        $tester = new CommandTester((new Application($kernel))->find('security:audit'));
        $tester->execute(['--format' => 'json', '--probe' => 'http://app.test/']);
        $report = json_decode($tester->getDisplay(), true, flags: \JSON_THROW_ON_ERROR);
        $requests = $kernel->getContainer()->get(RunningApplication::class)->requests;
        $kernel->shutdown();

        $findings = array_column($report['findings'], null, 'fingerprint');
        self::assertSame('low', $findings['public_route|account|GET']['severity'], 'a denial is reported, never trusted to lower the severity');
        self::assertStringContainsString('denied anyway (HTTP 302 → /en/login)', $findings['public_route|account|GET']['message']);
        self::assertSame('low', $findings['public_route|report|GET']['severity'], 'the body check let an anonymous client through');
        self::assertArrayNotHasKey('body_check_only|report|GET', $findings);
        self::assertStringContainsString('Confirmed by the HTTP probe (HTTP 200)', $findings['public_route|item|GET']['message']);
        self::assertSame('info', $findings['unresolved|service_controller|GET']['severity']);
        self::assertStringContainsString('denied (HTTP 403)', $findings['unresolved|service_controller|GET']['message']);
        if (TestKernel::supportsIsGrantedMethods()) {
            self::assertStringContainsString('proves nothing (HTTP 404)', $findings['public_route|comment|GET']['message']);
        }

        $item = array_values(array_filter($report['matrix'], static fn (array $row): bool => 'item' === $row['route']))[0];
        self::assertSame(['outcome' => 'reachable', 'status' => 200, 'location' => null, 'error' => null], $item['http']);

        self::assertSame(['GET'], array_values(array_unique(array_column($requests, 'method'))), 'only safe requests');
        $urls = array_column($requests, 'url');
        self::assertContains('http://app.test/en/account', $urls);
        self::assertNotContains('http://app.test/admin', $urls, 'protected routes are not requested');
        self::assertNotContains('http://app.test/en/account/delete', $urls, 'POST-only routes are not requested');
    }

    public function testItExplainsWhenSecurityBundleIsNotEnabled(): void
    {
        $tester = $this->runCommand([], withSecurity: false);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('SecurityBundle is not enabled', $tester->getDisplay());
    }

    /**
     * @return array<string, string> severity by fingerprint, in report order
     */
    private static function expectedFindings(): array
    {
        $expected = self::EXPECTED_FINDINGS;
        if (TestKernel::supportsIsGrantedMethods()) {
            // Sorted between public_route|account and public_route|item.
            $at = array_search('public_route|account|GET', array_keys($expected), true) + 1;
            $expected = \array_slice($expected, 0, $at, true) + ['public_route|comment|GET' => 'low'] + \array_slice($expected, $at, null, true);
        }

        return $expected;
    }

    /**
     * @param array<string, mixed> $input
     */
    private function runCommand(array $input, bool $withSecurity = true): CommandTester
    {
        $kernel = new TestKernel($withSecurity);
        $application = new Application($kernel);
        $tester = new CommandTester($application->find('security:audit'));
        $tester->execute($input);
        $kernel->shutdown();

        return $tester;
    }
}
