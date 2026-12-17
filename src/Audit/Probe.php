<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

use Symfony\Component\HttpFoundation\Request;

/**
 * A fabricated request for one route and one HTTP method, or the reason none could be built.
 */
final readonly class Probe
{
    /**
     * @param bool $anyMethod whether the route accepts every method (this probe stands for one of them)
     */
    public function __construct(
        public string $method,
        public bool $anyMethod,
        public ?Request $request,
        public ?string $unresolvedReason = null,
    ) {
    }
}
