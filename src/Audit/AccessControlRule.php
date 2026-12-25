<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestMatcherInterface;

/**
 * One `access_control` entry, in the order the compiled `security.access_map` evaluates it.
 */
final readonly class AccessControlRule
{
    private const PUBLIC_ATTRIBUTES = ['PUBLIC_ACCESS', 'IS_AUTHENTICATED_ANONYMOUSLY'];

    /**
     * @param list<mixed> $attributes   roles, or an Expression built from `allow_if`
     * @param bool        $conditional  whether the rule depends on something a route probe cannot reproduce
     *                                  (client IP, port, a custom request matcher), so that matching no
     *                                  route does not prove it dead
     * @param string|null $path         the path pattern, a regular expression
     */
    public function __construct(
        public int $index,
        public ?RequestMatcherInterface $matcher,
        public string $description,
        public array $attributes,
        public ?string $channel,
        public bool $conditional,
        public ?string $path = null,
    ) {
    }

    /**
     * The literal words of the path pattern: `^/(en|fr)/blog-posts/\d+$` gives `en`, `fr` and `blog-posts`.
     *
     * @return list<string>
     */
    public function pathWords(): array
    {
        // Character classes and escapes such as \d are not literals; an escaped dash is.
        $literal = preg_replace(['/\\\\-/', '/\[[^]]*]|\\\\./'], ['-', ' '], $this->path ?? '');
        preg_match_all('/\w+(?:-\w+)*/', (string) $literal, $matches);

        return array_values(array_unique($matches[0]));
    }

    public function matches(Request $request): bool
    {
        return null === $this->matcher || $this->matcher->matches($request);
    }

    /**
     * True when an `allow_if` expression is among the attributes: access is granted if it or any role
     * passes, and the audit cannot evaluate it.
     */
    public function hasExpression(): bool
    {
        foreach ($this->attributes as $attribute) {
            if (!\is_string($attribute)) {
                return true;
            }
        }

        return false;
    }

    /**
     * True when the rule lets an anonymous visitor through.
     */
    public function isPublic(): bool
    {
        foreach ($this->attributes as $attribute) {
            if (!\is_string($attribute) || !\in_array($attribute, self::PUBLIC_ATTRIBUTES, true)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @return list<string>
     */
    public function describeAttributes(): array
    {
        return array_map(static fn (mixed $attribute): string => \is_string($attribute) ? $attribute : 'allow_if: '.$attribute, $this->attributes);
    }
}
