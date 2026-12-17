<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

use Symfony\Component\HttpFoundation\Request;

/**
 * The application's `access_control` rules, collected at compile time from the `security.access_map` definition.
 */
final readonly class AccessControlRules
{
    /**
     * @param list<AccessControlRule> $rules
     */
    public function __construct(
        public array $rules = [],
    ) {
    }

    /**
     * Same first-match-wins walk as {@see \Symfony\Component\Security\Http\AccessMap::getPatterns()},
     * but returning the rule itself, so the audit knows which rule each route hits.
     */
    public function match(Request $request): ?AccessControlRule
    {
        foreach ($this->rules as $rule) {
            if ($rule->matches($request)) {
                return $rule;
            }
        }

        return null;
    }
}
