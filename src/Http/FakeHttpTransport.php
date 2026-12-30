<?php

declare(strict_types=1);

namespace SiteProbe\Http;

use Closure;
use SiteProbe\Exceptions\TransportException;

/**
 * Deterministic offline HTTP transport for unit tests, demos, and air-gapped CI runs.
 */
final class FakeHttpTransport implements HttpTransportInterface
{
    /** @var array<string, HttpResponse|Closure(string, string, array<string, string>): HttpResponse> */
    private array $routes = [];

    /** @var list<array{method: string, url: string, headers: array<string, string>}> */
    public private(set) array $requests = [];

    /**
     * @param array<string, HttpResponse|Closure(string, string, array<string, string>): HttpResponse> $routes
     */
    public function __construct(array $routes = [])
    {
        foreach ($routes as $url => $handler) {
            $this->register($url, $handler);
        }
    }

    /**
     * @param HttpResponse|Closure(string, string, array<string, string>): HttpResponse $responseOrHandler
     */
    public function register(string $url, HttpResponse|Closure $responseOrHandler): self
    {
        $this->routes[UrlNormalizer::normalize($url)] = $responseOrHandler;
        return $this;
    }

    public function send(
        string $method,
        string $url,
        array $headers = [],
        float $timeoutSeconds = 10.0,
    ): HttpResponse {
        $normalized = UrlNormalizer::normalize($url);
        $this->requests[] = [
            'method' => strtoupper($method),
            'url' => $normalized,
            'headers' => $headers,
        ];

        if (!isset($this->routes[$normalized])) {
            throw new TransportException(sprintf('No fake HTTP route registered for %s.', $normalized));
        }

        $entry = $this->routes[$normalized];
        if ($entry instanceof Closure) {
            return $entry(strtoupper($method), $normalized, $headers);
        }

        return $entry;
    }
}
