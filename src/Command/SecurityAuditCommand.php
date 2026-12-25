<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Command;

use MarilenaRM\SecurityAuditBundle\Audit\AuditReport;
use MarilenaRM\SecurityAuditBundle\Audit\Auditor;
use MarilenaRM\SecurityAuditBundle\Audit\Baseline;
use MarilenaRM\SecurityAuditBundle\Audit\Finding;
use MarilenaRM\SecurityAuditBundle\Audit\HttpProber;
use MarilenaRM\SecurityAuditBundle\Audit\RouteAccess;
use MarilenaRM\SecurityAuditBundle\Audit\Severity;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Contracts\HttpClient\HttpClientInterface;

#[AsCommand(name: 'security:audit', description: 'Audits which routes an anonymous client can reach, and which access_control rules protect nothing')]
final class SecurityAuditCommand extends Command
{
    private const FORMATS = ['txt', 'json'];

    /**
     * @param HttpClientInterface $httpClient the audit's own client, not the application's: that one may send credentials
     */
    public function __construct(
        private readonly ?Auditor $auditor,
        private readonly HttpClientInterface $httpClient,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addOption('format', null, InputOption::VALUE_REQUIRED, 'Output format: '.implode(', ', self::FORMATS), 'txt')
            ->addOption('baseline', null, InputOption::VALUE_REQUIRED, 'JSON file of accepted findings, which no longer fail the audit')
            ->addOption('generate-baseline', null, InputOption::VALUE_REQUIRED, 'Write every current finding to this JSON file and exit')
            ->addOption('fail-on', null, InputOption::VALUE_REQUIRED, 'Lowest severity of a new finding that fails the audit: '.implode(', ', array_column(Severity::cases(), 'value')), Severity::Medium->value)
            ->addOption('show-routes', null, InputOption::VALUE_NONE, 'Also print how every route is protected')
            ->addOption('probe', null, InputOption::VALUE_REQUIRED, 'Base URL of a running instance: anonymous GET requests confirm or correct the routes not seen as protected')
            ->addOption('probe-login-pattern', null, InputOption::VALUE_REQUIRED, 'Regular expression matched against the path of a same-origin redirect to recognise the login page', HttpProber::DEFAULT_LOGIN_PATTERN)
            ->setHelp(<<<'HELP'
                The <info>%command.name%</info> command sends a probe request for every route through the
                application's compiled firewalls and access_control rules, and reads the controllers'
                #[IsGranted] attributes. It reports:

                  * routes an anonymous client can reach, the ones that modify state first;
                  * access_control rules that match no route, and so protect nothing;
                  * routes protected only by a check inside the controller body.

                Run it in the environment you deploy, as access_control may differ per environment:

                  <info>php %command.full_name% --env=prod</info>

                To confirm the findings against a running instance, send it anonymous GET requests. Use a local
                or staging instance, never production: a GET route that wrongly changes data would run.

                  <info>php %command.full_name% --probe=http://localhost:8000</info>

                Accept the findings you have reviewed, such as a public login page, with a baseline:

                  <info>php %command.full_name% --generate-baseline=security-audit-baseline.json</info>
                  <info>php %command.full_name% --baseline=security-audit-baseline.json</info>
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);

        if (null === $this->auditor) {
            $io->error('SecurityBundle is not enabled in this application: there are no firewalls or access_control rules to audit.');

            return self::FAILURE;
        }

        $format = $input->getOption('format');
        if (!\in_array($format, self::FORMATS, true)) {
            $io->error(\sprintf('Unknown format "%s". Use one of: %s.', $format, implode(', ', self::FORMATS)));

            return self::INVALID;
        }
        $failOn = Severity::tryFrom((string) $input->getOption('fail-on'));
        if (null === $failOn) {
            $io->error(\sprintf('Unknown severity "%s". Use one of: %s.', $input->getOption('fail-on'), implode(', ', array_column(Severity::cases(), 'value'))));

            return self::INVALID;
        }

        $httpProber = null;
        if (null !== $baseUrl = $input->getOption('probe')) {
            if (null !== $problem = HttpProber::validateBaseUrl($baseUrl)) {
                $io->error(\sprintf('The --probe value "%s" is refused: %s.', $baseUrl, $problem));

                return self::INVALID;
            }
            $loginPattern = (string) $input->getOption('probe-login-pattern');
            if (false === @preg_match($loginPattern, '')) {
                $io->error(\sprintf('The --probe-login-pattern value "%s" is not a valid regular expression.', $loginPattern));

                return self::INVALID;
            }
            $httpProber = new HttpProber($this->httpClient, $baseUrl, $loginPattern);
        }

        $report = $this->auditor->audit($httpProber);

        if (null !== $file = $input->getOption('generate-baseline')) {
            Baseline::write($file, $report->findings);
            $io->success(\sprintf('%d findings written to "%s".', \count($report->findings), $file));

            return self::SUCCESS;
        }

        $baseline = null !== ($file = $input->getOption('baseline')) ? Baseline::load($file) : Baseline::empty();
        $newFindings = array_values(array_filter($report->findings, static fn (Finding $finding): bool => !$baseline->contains($finding)));
        $failed = [] !== array_filter($newFindings, static fn (Finding $finding): bool => $finding->severity->isAtLeast($failOn));

        if ('json' === $format) {
            $output->writeln(json_encode($this->toArray($report, $baseline), \JSON_PRETTY_PRINT | \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE | \JSON_THROW_ON_ERROR));
        } else {
            $this->render($io, $report, $newFindings, $input->getOption('show-routes'));
            if ($failed) {
                $io->error(\sprintf('%d new findings, at least one of severity "%s" or higher.', \count($newFindings), $failOn->value));
            } else {
                $io->success(\sprintf('No new finding of severity "%s" or higher.', $failOn->value));
            }
        }

        return $failed ? self::FAILURE : self::SUCCESS;
    }

    /**
     * @param list<Finding> $newFindings
     */
    private function render(SymfonyStyle $io, AuditReport $report, array $newFindings, bool $showRoutes): void
    {
        $io->title('Security audit');
        $io->text(\sprintf('%d routes, %d probes, %d access_control rules.', $report->routeCount, \count($report->routes), \count($report->rules)));

        if ($showRoutes) {
            $io->section('Routes');
            $io->table(
                ['Route', 'Method', 'Path', 'Firewall', 'access_control', '#[IsGranted]', 'Verdict', 'HTTP'],
                array_map(static fn (RouteAccess $access): array => [
                    $access->route,
                    $access->anyMethod ? 'ANY ('.$access->method.')' : $access->method,
                    $access->path,
                    $access->firewall ?? '-',
                    null === $access->rule ? '-' : '#'.$access->rule->index,
                    implode(', ', $access->controllerAccess->isGranted) ?: '-',
                    $access->verdict->value,
                    $access->http?->describe() ?? '-',
                ], $report->routes),
            );
        }

        if ([] !== $report->rules) {
            $io->section('access_control rules');
            $rows = [];
            foreach ($report->rules as $rule) {
                $hits = $report->ruleHits[$rule->index];
                $rows[] = ['#'.$rule->index, $rule->description, implode(', ', $rule->describeAttributes()) ?: '-', $hits, 0 === $hits ? '<comment>matches no route</comment>' : ''];
            }
            $io->table(['#', 'Rule', 'Roles', 'Probes', ''], $rows);
        }

        $io->section(\sprintf('Findings (%d new, %d baselined)', \count($newFindings), \count($report->findings) - \count($newFindings)));
        foreach ($newFindings as $finding) {
            $io->writeln(\sprintf('<%s>[%s]</> %s <info>%s</info>%s', self::style($finding->severity), strtoupper($finding->severity->value), $finding->check, $finding->subject, null === $finding->method ? '' : ' '.$finding->method));
            $io->writeln('    '.$finding->message);
        }
    }

    private static function style(Severity $severity): string
    {
        return match ($severity) {
            Severity::High => 'fg=white;bg=red',
            Severity::Medium => 'fg=red',
            Severity::Low => 'fg=yellow',
            Severity::Info => 'fg=cyan',
        };
    }

    /**
     * @return array<string, mixed>
     */
    private function toArray(AuditReport $report, Baseline $baseline): array
    {
        return [
            'routes' => $report->routeCount,
            'probes' => \count($report->routes),
            'access_control' => array_map(static fn ($rule): array => [
                'index' => $rule->index,
                'rule' => $rule->description,
                'roles' => $rule->describeAttributes(),
                'requires_channel' => $rule->channel,
                'conditional' => $rule->conditional,
                'probes' => $report->ruleHits[$rule->index],
            ], $report->rules),
            'findings' => array_map(static fn (Finding $finding): array => [
                'check' => $finding->check,
                'severity' => $finding->severity->value,
                'subject' => $finding->subject,
                'method' => $finding->method,
                'message' => $finding->message,
                'fingerprint' => $finding->fingerprint(),
                'baselined' => $baseline->contains($finding),
            ], $report->findings),
            'matrix' => array_map(static fn (RouteAccess $access): array => [
                'route' => $access->route,
                'method' => $access->method,
                'any_method' => $access->anyMethod,
                'path' => $access->path,
                'probe' => $access->probeUrl,
                'protected_probe' => $access->protectedUrl,
                'controller' => $access->controller,
                'firewall' => $access->firewall,
                'security_enabled' => $access->securityEnabled,
                'access_control' => $access->rule?->index,
                'is_granted' => $access->controllerAccess->isGranted,
                'body_checks' => $access->controllerAccess->bodyChecks,
                'verdict' => $access->verdict->value,
                'http' => null === $access->http ? null : [
                    'outcome' => $access->http->outcome->value,
                    'status' => $access->http->status,
                    'location' => $access->http->location,
                    'error' => $access->http->error,
                ],
            ], $report->routes),
        ];
    }
}
