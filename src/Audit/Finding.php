<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

final readonly class Finding
{
    public const DEAD_ACCESS_CONTROL = 'dead_access_control';
    public const PUBLIC_MUTATION = 'public_mutation';
    public const PARTIALLY_PROTECTED = 'partially_protected';
    public const PUBLIC_ROUTE = 'public_route';
    public const BODY_CHECK_ONLY = 'body_check_only';
    public const INCONSISTENT = 'inconsistent';
    public const UNRESOLVED = 'unresolved';

    /**
     * @param string $subject the route name, or the rule description for an access_control finding
     */
    public function __construct(
        public string $check,
        public Severity $severity,
        public string $subject,
        public ?string $method,
        public string $message,
    ) {
    }

    /**
     * Stable across runs and rule reordering: it names the route or the rule's content, never a position.
     */
    public function fingerprint(): string
    {
        return implode('|', [$this->check, $this->subject, $this->method ?? '*']);
    }
}
