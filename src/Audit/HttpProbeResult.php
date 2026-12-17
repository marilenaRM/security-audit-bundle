<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

/**
 * What a running application answered to an anonymous request.
 */
final readonly class HttpProbeResult
{
    public function __construct(
        public HttpOutcome $outcome,
        public ?int $status,
        public ?string $location = null,
        public ?string $error = null,
    ) {
    }

    public function describe(): string
    {
        return match (true) {
            null !== $this->error => 'request failed: '.$this->error,
            null !== $this->location => \sprintf('HTTP %d → %s', $this->status, $this->location),
            default => \sprintf('HTTP %d', $this->status),
        };
    }
}
