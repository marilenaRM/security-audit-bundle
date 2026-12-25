<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Unit;

use MarilenaRM\SecurityAuditBundle\Audit\AccessControlRule;
use PHPUnit\Framework\TestCase;

final class AccessControlRuleTest extends TestCase
{
    public function testPublicAttributes(): void
    {
        self::assertTrue($this->rule([])->isPublic());
        self::assertTrue($this->rule(['PUBLIC_ACCESS'])->isPublic());
        self::assertFalse($this->rule(['PUBLIC_ACCESS', 'ROLE_USER'])->isPublic());
    }

    public function testAnAllowIfExpressionIsNeitherPublicNorProtection(): void
    {
        // Stands for the Expression SecurityBundle builds from `allow_if`, without requiring symfony/expression-language.
        $expression = new class implements \Stringable {
            public function __toString(): string
            {
                return 'true';
            }
        };
        $rule = $this->rule(['ROLE_USER', $expression]);

        self::assertTrue($rule->hasExpression());
        self::assertFalse($rule->isPublic());
        self::assertSame(['ROLE_USER', 'allow_if: true'], $rule->describeAttributes());
        self::assertFalse($this->rule(['ROLE_USER'])->hasExpression());
    }

    /**
     * @param list<mixed> $attributes
     */
    private function rule(array $attributes): AccessControlRule
    {
        return new AccessControlRule(0, null, 'any request', $attributes, null, false);
    }

    public function testPathWordsAreTheLiteralsOfThePattern(): void
    {
        $words = static fn (?string $path): array => (new AccessControlRule(0, null, 'rule', [], null, false, $path))->pathWords();

        self::assertSame(['en', 'fr', 'blog-posts'], $words('^/(en|fr)/blog\-posts/[a-z]+/\d+$'));
        self::assertSame([], $words(null));
    }
}
