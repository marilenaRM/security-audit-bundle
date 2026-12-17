<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

/**
 * How one route, for one HTTP method, is protected.
 */
final readonly class RouteAccess
{
    public function __construct(
        public string $route,
        public string $method,
        public bool $anyMethod,
        public string $path,
        public ?string $probeUrl,
        public ?string $controller,
        public ?string $firewall,
        public bool $securityEnabled,
        public ?AccessControlRule $rule,
        public ControllerAccess $controllerAccess,
        public Verdict $verdict,
        public ?string $unresolvedReason = null,
        public ?HttpProbeResult $http = null,
    ) {
    }
}
