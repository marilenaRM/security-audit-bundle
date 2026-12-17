<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Unit;

use MarilenaRM\SecurityAuditBundle\Audit\Baseline;
use MarilenaRM\SecurityAuditBundle\Audit\Finding;
use MarilenaRM\SecurityAuditBundle\Audit\Severity;
use PHPUnit\Framework\TestCase;

final class BaselineTest extends TestCase
{
    private string $file;

    protected function setUp(): void
    {
        $this->file = tempnam(sys_get_temp_dir(), 'baseline');
    }

    protected function tearDown(): void
    {
        @unlink($this->file);
    }

    public function testItMatchesFindingsByFingerprintNotByMessage(): void
    {
        $finding = new Finding(Finding::PUBLIC_ROUTE, Severity::Low, 'login', 'GET', 'old wording');
        Baseline::write($this->file, [$finding]);

        $baseline = Baseline::load($this->file);

        self::assertTrue($baseline->contains(new Finding(Finding::PUBLIC_ROUTE, Severity::Low, 'login', 'GET', 'new wording')));
        self::assertFalse($baseline->contains(new Finding(Finding::PUBLIC_ROUTE, Severity::Low, 'login', 'POST', 'old wording')));
    }

    public function testAMalformedFileIsRejected(): void
    {
        file_put_contents($this->file, '{"fingerprint": "x"}');

        $this->expectExceptionMessage('must contain a JSON list');
        Baseline::load($this->file);
    }
}
