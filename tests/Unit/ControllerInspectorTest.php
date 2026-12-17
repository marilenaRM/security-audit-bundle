<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Unit;

use MarilenaRM\SecurityAuditBundle\Audit\ControllerInspector;
use MarilenaRM\SecurityAuditBundle\Tests\Fixtures\Controller\AppController;
use MarilenaRM\SecurityAuditBundle\Tests\Fixtures\Controller\BodyCheckController;
use MarilenaRM\SecurityAuditBundle\Tests\Fixtures\Controller\InvokableController;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ControllerInspectorTest extends TestCase
{
    public function testItReadsIsGrantedOnTheClassAndTheMethod(): void
    {
        $inspector = new ControllerInspector(['denyAccessUnlessGranted']);

        self::assertSame(['ROLE_ADMIN'], $inspector->inspect(InvokableController::class)->isGranted);
        self::assertSame(['ROLE_USER'], $inspector->inspect(AppController::class.'::editProfile')->isGranted);
        self::assertSame(['ROLE_USER'], $inspector->inspect([AppController::class, 'editProfile'])->isGranted);
    }

    public function testItFindsOnlyRealCallsInsideTheMethod(): void
    {
        $inspector = new ControllerInspector(['denyAccessUnlessGranted', 'isGranted', 'getUser']);

        self::assertSame([], $inspector->inspect(BodyCheckController::class.'::commentedOut')->bodyChecks);
        self::assertSame([], $inspector->inspect(BodyCheckController::class.'::nextMethodChecks')->bodyChecks, 'the next method\'s call is out of range');
        self::assertSame(['denyAccessUnlessGranted'], $inspector->inspect(BodyCheckController::class.'::checks')->bodyChecks);
        self::assertSame(['getUser'], $inspector->inspect(BodyCheckController::class.'::houseGuard')->bodyChecks, 'configured house guard, nullsafe call');
    }

    public function testAHouseGuardCountsOnlyWhenConfigured(): void
    {
        self::assertSame([], (new ControllerInspector(['denyAccessUnlessGranted']))->inspect(BodyCheckController::class.'::houseGuard')->bodyChecks);
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function unresolvedControllers(): iterable
    {
        yield 'service id' => ['app.controller::run'];
        yield 'missing method' => [AppController::class.'::missing'];
        yield 'non-invokable class' => [AppController::class];
        yield 'closure' => [static fn () => null];
        yield 'none' => [null];
    }

    #[DataProvider('unresolvedControllers')]
    public function testControllersItCannotReadAreUnresolved(mixed $controller): void
    {
        self::assertFalse((new ControllerInspector([]))->inspect($controller)->isResolved());
    }
}
