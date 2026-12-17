<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Fixtures;

use Symfony\Component\HttpClient\Response\MockResponse;

/**
 * What a running TestKernel application answers to anonymous requests, for the --probe tests.
 */
final class RunningApplication
{
    /** @var list<array{method: string, url: string}> */
    public array $requests = [];

    /**
     * @param array<string, mixed> $options
     */
    public function __invoke(string $method, string $url, array $options): MockResponse
    {
        $this->requests[] = ['method' => $method, 'url' => $url];

        return match (parse_url($url, \PHP_URL_PATH)) {
            // Statically public, denied at runtime by something the audit cannot see.
            '/en/account' => new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location' => '/en/login']]),
            // Protected only by a body check, yet reachable.
            '/report' => new MockResponse('ok'),
            '/item/1' => new MockResponse('ok'),
            '/service' => new MockResponse('', ['http_code' => 403]),
            default => new MockResponse('', ['http_code' => 404]),
        };
    }
}
