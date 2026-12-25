<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

/**
 * How one route, for one HTTP method, is protected.
 */
final readonly class RouteAccess
{
    /**
     * @param string|null $probeUrl     the URL the verdict is about: the public one when the route is partially protected
     * @param string|null $protectedUrl a URL $rule protects, when the route is partially protected
     */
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
        public ?string $protectedUrl = null,
    ) {
    }
}
