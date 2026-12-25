<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

/**
 * What a controller declares about access: `#[IsGranted]` attributes and access checks called in its body.
 */
final readonly class ControllerAccess
{
    /**
     * @param list<string>       $isGranted        the `#[IsGranted]` attributes of the class and of the method
     * @param list<list<string>> $isGrantedMethods the HTTP methods each of them is restricted to, by the same index; empty for all
     * @param list<string>       $bodyChecks       the access-check methods the controller body calls
     */
    public function __construct(
        public ?string $class,
        public ?string $method,
        public array $isGranted = [],
        public array $isGrantedMethods = [],
        public array $bodyChecks = [],
    ) {
    }

    /**
     * The `#[IsGranted]` attributes that keep anonymous clients out, for a request with this HTTP method.
     * `PUBLIC_ACCESS` does not: Symfony grants it to everyone.
     *
     * @return list<string>
     */
    public function isGrantedFor(string $httpMethod): array
    {
        $applying = [];
        foreach ($this->isGranted as $i => $attribute) {
            $methods = $this->isGrantedMethods[$i] ?? [];
            if ('PUBLIC_ACCESS' !== $attribute && ([] === $methods || \in_array($httpMethod, $methods, true))) {
                $applying[] = $attribute;
            }
        }

        return $applying;
    }

    public function isResolved(): bool
    {
        return null !== $this->class;
    }
}
