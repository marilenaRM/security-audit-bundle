<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Command;

use MarilenaRM\SecurityAuditBundle\Audit\AuditReport;
use MarilenaRM\SecurityAuditBundle\Audit\Auditor;
use MarilenaRM\SecurityAuditBundle\Audit\Baseline;
use MarilenaRM\SecurityAuditBundle\Audit\Finding;
use MarilenaRM\SecurityAuditBundle\Audit\RouteAccess;
use MarilenaRM\SecurityAuditBundle\Audit\Severity;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(name: 'security:audit', description: 'Audits which routes an anonymous client can reach, and which access_control rules protect nothing')]
final class SecurityAuditCommand extends Command
{
    private const FORMATS = ['txt', 'json'];

    public function __construct(
        private readonly ?Auditor $auditor,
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
            ->setHelp(<<<'HELP'
                The <info>%command.name%</info> command sends a probe request for every route through the
                application's compiled firewalls and access_control rules, and reads the controllers'
                #[IsGranted] attributes. It reports:

                  * routes an anonymous client can reach, the ones that modify state first;
                  * access_control rules that match no route, and so protect nothing;
                  * routes protected only by a check inside the controller body.

                Run it in the environment you deploy, as access_control may differ per environment:

                  <info>php %command.full_name% --env=prod</info>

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

        $report = $this->auditor->audit();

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
                ['Route', 'Method', 'Path', 'Firewall', 'access_control', '#[IsGranted]', 'Verdict'],
                array_map(static fn (RouteAccess $access): array => [
                    $access->route,
                    $access->anyMethod ? 'ANY ('.$access->method.')' : $access->method,
                    $access->path,
                    $access->firewall ?? '-',
                    null === $access->rule ? '-' : '#'.$access->rule->index,
                    implode(', ', $access->controllerAccess->isGranted) ?: '-',
                    $access->verdict->value,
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
                'controller' => $access->controller,
                'firewall' => $access->firewall,
                'security_enabled' => $access->securityEnabled,
                'access_control' => $access->rule?->index,
                'is_granted' => $access->controllerAccess->isGranted,
                'body_checks' => $access->controllerAccess->bodyChecks,
                'verdict' => $access->verdict->value,
            ], $report->routes),
        ];
    }
}
