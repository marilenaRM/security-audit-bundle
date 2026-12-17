<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

final readonly class AuditReport
{
    /**
     * @param list<AccessControlRule> $rules
     * @param array<int, int>         $ruleHits number of probes each rule matched, by rule index
     * @param list<RouteAccess>       $routes
     * @param list<Finding>           $findings
     */
    public function __construct(
        public int $routeCount,
        public array $rules,
        public array $ruleHits,
        public array $routes,
        public array $findings,
    ) {
    }
}
