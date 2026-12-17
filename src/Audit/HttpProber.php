<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Sends anonymous GET requests to a running instance of the application.
 *
 * Only safe methods are sent: a POST, PUT, PATCH or DELETE accepted anonymously could change data.
 */
final readonly class HttpProber
{
    public const DEFAULT_LOGIN_PATTERN = '#/login/?$#';

    /**
     * @param string $baseUrl      the running application, such as https://staging.example.com
     * @param string $loginPattern regular expression matched against the path of a same-origin redirect to recognise the login page
     */
    public function __construct(
        private HttpClientInterface $httpClient,
        private string $baseUrl,
        private string $loginPattern = self::DEFAULT_LOGIN_PATTERN,
    ) {
    }

    /**
     * Rejects what would make a probe something else than an anonymous request to the route: credentials in the
     * URL are sent as Basic auth, and a query or fragment would end up in front of the route's path.
     *
     * @return string|null why the base URL is refused, or null when it is usable
     */
    public static function validateBaseUrl(string $baseUrl): ?string
    {
        $parts = parse_url($baseUrl);

        return match (true) {
            false === $parts || !\in_array($parts['scheme'] ?? null, ['http', 'https'], true) || !isset($parts['host']) => 'it must be an http:// or https:// URL',
            isset($parts['user']) || isset($parts['pass']) => 'it must not contain credentials: probes are anonymous',
            isset($parts['query']) || isset($parts['fragment']) => 'it must not contain a query string or a fragment',
            default => null,
        };
    }

    /**
     * @param string $requestUri the path and query of the probe, such as /en/contract
     */
    public function probe(string $requestUri): HttpProbeResult
    {
        try {
            $response = $this->httpClient->request('GET', rtrim($this->baseUrl, '/').$requestUri, [
                'max_redirects' => 0,
                'timeout' => 10,
                'headers' => ['Accept' => 'text/html,application/json;q=0.9,*/*;q=0.8'],
            ]);
            $status = $response->getStatusCode();
            $location = $response->getHeaders(false)['location'][0] ?? null;
        } catch (ExceptionInterface $e) {
            return new HttpProbeResult(HttpOutcome::Inconclusive, null, error: $e->getMessage());
        }

        $outcome = match (true) {
            $status >= 200 && $status < 300 => HttpOutcome::Reachable,
            401 === $status, 403 === $status => HttpOutcome::Denied,
            $status >= 300 && $status < 400 && null !== $location && $this->isLoginPage($location) => HttpOutcome::Denied,
            default => HttpOutcome::Inconclusive,
        };

        return new HttpProbeResult($outcome, $status, $location);
    }

    private function isLoginPage(string $location): bool
    {
        $target = parse_url($location);
        if (false === $target) {
            return false;
        }
        // A redirect to another host is not this application's login page.
        if (isset($target['host']) && strcasecmp($target['host'], (string) parse_url($this->baseUrl, \PHP_URL_HOST)) !== 0) {
            return false;
        }

        return 1 === preg_match($this->loginPattern, $target['path'] ?? '');
    }
}
