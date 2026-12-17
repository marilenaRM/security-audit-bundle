<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Reads the access checks a controller declares, without running it.
 */
final class ControllerInspector
{
    /** @var array<string, list<array{0: int|string, 1: string, 2: int}>> */
    private array $tokens = [];

    /**
     * @param list<string> $accessCheckMethods method names whose call in a controller body counts as an
     *                                         access check, such as `denyAccessUnlessGranted`
     */
    public function __construct(
        private readonly array $accessCheckMethods,
    ) {
    }

    /**
     * Resolves `Class::method` and invokable `Class` controllers. Service ids and closures are not resolved:
     * their class is not known without the container.
     */
    public function inspect(mixed $controller): ControllerAccess
    {
        $controller = self::name($controller);
        if (null === $controller) {
            return new ControllerAccess(null, null);
        }

        [$class, $method] = str_contains($controller, '::') ? explode('::', $controller, 2) : [$controller, '__invoke'];
        if (!class_exists($class) || !method_exists($class, $method)) {
            return new ControllerAccess(null, null);
        }

        $reflectionMethod = new \ReflectionMethod($class, $method);
        $isGranted = [];
        $isGrantedMethods = [];
        // The class read is the routed one, as Symfony's IsGranted listener does, not the declaring one.
        foreach ([new \ReflectionClass($class), $reflectionMethod] as $reflector) {
            foreach ($reflector->getAttributes(IsGranted::class, \ReflectionAttribute::IS_INSTANCEOF) as $attribute) {
                $instance = $attribute->newInstance();
                $isGranted[] = self::describe($instance);
                // `methods` appeared in Symfony 7.4; before, an #[IsGranted] applied to every method.
                $isGrantedMethods[] = property_exists($instance, 'methods') ? array_values($instance->methods) : [];
            }
        }

        return new ControllerAccess($class, $method, $isGranted, $isGrantedMethods, $this->bodyChecks($reflectionMethod));
    }

    /**
     * The controller as a `Class::method` or service string; `[Class, 'method']` arrays come from PHP route configuration.
     */
    public static function name(mixed $controller): ?string
    {
        if (\is_array($controller) && array_is_list($controller) && 2 === \count($controller) && \is_string($controller[0]) && \is_string($controller[1])) {
            return $controller[0].'::'.$controller[1];
        }

        return \is_string($controller) ? $controller : null;
    }

    private static function describe(IsGranted $isGranted): string
    {
        $attribute = $isGranted->attribute;

        return match (true) {
            \is_string($attribute) => $attribute,
            $attribute instanceof \Stringable => 'expression('.$attribute.')',
            default => get_debug_type($attribute),
        };
    }

    /**
     * @return list<string>
     */
    private function bodyChecks(\ReflectionMethod $method): array
    {
        $file = $method->getFileName();
        if (false === $file || [] === $this->accessCheckMethods) {
            return [];
        }

        $tokens = $this->tokens[$file] ??= array_values(array_filter(
            token_get_all((string) file_get_contents($file)),
            static fn (array|string $token): bool => \is_string($token) || !\in_array($token[0], [\T_WHITESPACE, \T_COMMENT, \T_DOC_COMMENT], true),
        ));
        $start = (int) $method->getStartLine();
        $end = (int) $method->getEndLine();

        $found = [];
        $line = 0;
        foreach ($tokens as $i => $token) {
            if (\is_array($token)) {
                $line = $token[2];
            }
            if ($line < $start || !\is_array($token) || !\in_array($token[0], [\T_OBJECT_OPERATOR, \T_NULLSAFE_OBJECT_OPERATOR, \T_DOUBLE_COLON], true)) {
                continue;
            }
            if ($line > $end) {
                break;
            }
            $name = $tokens[$i + 1] ?? null;
            if (\is_array($name) && \T_STRING === $name[0] && '(' === ($tokens[$i + 2] ?? null) && \in_array($name[1], $this->accessCheckMethods, true)) {
                $found[$name[1]] = true;
            }
        }

        return array_keys($found);
    }
}
