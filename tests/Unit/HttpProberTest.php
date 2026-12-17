<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Unit;

use MarilenaRM\SecurityAuditBundle\Audit\HttpOutcome;
use MarilenaRM\SecurityAuditBundle\Audit\HttpProber;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Exception\TransportException;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

final class HttpProberTest extends TestCase
{
    /**
     * @return iterable<string, array{MockResponse, HttpOutcome}>
     */
    public static function answers(): iterable
    {
        yield '200' => [new MockResponse('ok'), HttpOutcome::Reachable];
        yield '204' => [new MockResponse('', ['http_code' => 204]), HttpOutcome::Reachable];
        yield '401' => [new MockResponse('', ['http_code' => 401]), HttpOutcome::Denied];
        yield '403' => [new MockResponse('', ['http_code' => 403]), HttpOutcome::Denied];
        yield 'redirect to login' => [new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location' => 'http://app.test/en/login']]), HttpOutcome::Denied];
        yield 'other redirect' => [new MockResponse('', ['http_code' => 301, 'response_headers' => ['Location' => '/en/']]), HttpOutcome::Inconclusive];
        yield 'login-like path' => [new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location' => '/loginfoo']]), HttpOutcome::Inconclusive];
        yield 'login only in the query' => [new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location' => '/done?next=/login']]), HttpOutcome::Inconclusive];
        yield 'login on another host' => [new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location' => 'https://sso.example.com/login']]), HttpOutcome::Inconclusive];
        yield '404' => [new MockResponse('', ['http_code' => 404]), HttpOutcome::Inconclusive];
        yield '500' => [new MockResponse('', ['http_code' => 500]), HttpOutcome::Inconclusive];
    }

    #[DataProvider('answers')]
    public function testOutcome(MockResponse $response, HttpOutcome $expected): void
    {
        $prober = new HttpProber(new MockHttpClient($response), 'http://app.test');

        self::assertSame($expected, $prober->probe('/page')->outcome);
    }

    public function testItSendsOneAnonymousGetWithoutFollowingRedirects(): void
    {
        $sent = [];
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$sent): MockResponse {
            $sent = [$method, $url, $options['max_redirects'], $options['normalized_headers']['cookie'] ?? null, $options['normalized_headers']['authorization'] ?? null];

            return new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location' => '/login']]);
        });

        $result = (new HttpProber($client, 'https://staging.example.com/'))->probe('/en/contract?x=1');

        self::assertSame(['GET', 'https://staging.example.com/en/contract?x=1', 0, null, null], $sent);
        self::assertSame('HTTP 302 → /login', $result->describe());
    }

    public function testACustomLoginPattern(): void
    {
        $response = new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location' => '/connexion']]);

        self::assertSame(HttpOutcome::Denied, (new HttpProber(new MockHttpClient($response), 'http://app.test', '#/connexion#'))->probe('/')->outcome);
    }

    /**
     * @return iterable<string, array{string, string|null}>
     */
    public static function baseUrls(): iterable
    {
        yield 'plain' => ['http://app.test', null];
        yield 'with path' => ['https://app.test/prefix/', null];
        yield 'no scheme' => ['app.test', 'it must be an http:// or https:// URL'];
        yield 'other scheme' => ['ftp://app.test', 'it must be an http:// or https:// URL'];
        yield 'credentials' => ['http://user:secret@app.test', 'it must not contain credentials: probes are anonymous'];
        yield 'query' => ['http://app.test/?a=1', 'it must not contain a query string or a fragment'];
        yield 'fragment' => ['http://app.test/#x', 'it must not contain a query string or a fragment'];
    }

    #[DataProvider('baseUrls')]
    public function testBaseUrlValidation(string $baseUrl, ?string $problem): void
    {
        self::assertSame($problem, HttpProber::validateBaseUrl($baseUrl));
    }

    public function testANetworkErrorIsInconclusive(): void
    {
        $client = new MockHttpClient(static fn () => throw new TransportException('Connection refused'));

        $result = (new HttpProber($client, 'http://app.test'))->probe('/');

        self::assertSame(HttpOutcome::Inconclusive, $result->outcome);
        self::assertSame('request failed: Connection refused', $result->describe());
    }
}
