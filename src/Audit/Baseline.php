<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

/**
 * Findings already reviewed and accepted, such as a public login page, so that only new ones fail the audit.
 *
 * Stored as JSON: a list of {fingerprint, message} objects. The message is only there for the reader;
 * add a "reason" key to record why a finding is accepted.
 */
final readonly class Baseline
{
    /**
     * @param array<string, true> $fingerprints
     */
    private function __construct(
        private array $fingerprints,
    ) {
    }

    public static function empty(): self
    {
        return new self([]);
    }

    public static function load(string $file): self
    {
        $content = @file_get_contents($file);
        if (false === $content) {
            throw new \RuntimeException(\sprintf('Cannot read the baseline file "%s".', $file));
        }

        $entries = json_decode($content, true, flags: \JSON_THROW_ON_ERROR);
        if (!\is_array($entries) || !array_is_list($entries)) {
            throw new \RuntimeException(\sprintf('The baseline file "%s" must contain a JSON list.', $file));
        }

        $fingerprints = [];
        foreach ($entries as $entry) {
            if (!\is_array($entry) || !\is_string($entry['fingerprint'] ?? null)) {
                throw new \RuntimeException(\sprintf('Every entry of the baseline file "%s" needs a "fingerprint" string.', $file));
            }
            $fingerprints[$entry['fingerprint']] = true;
        }

        return new self($fingerprints);
    }

    /**
     * @param list<Finding> $findings
     */
    public static function write(string $file, array $findings): void
    {
        $entries = array_map(static fn (Finding $finding): array => ['fingerprint' => $finding->fingerprint(), 'message' => $finding->message], $findings);

        if (false === @file_put_contents($file, json_encode($entries, \JSON_PRETTY_PRINT | \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE | \JSON_THROW_ON_ERROR)."\n")) {
            throw new \RuntimeException(\sprintf('Cannot write the baseline file "%s".', $file));
        }
    }

    public function contains(Finding $finding): bool
    {
        return isset($this->fingerprints[$finding->fingerprint()]);
    }
}
