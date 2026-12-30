<?php

declare(strict_types=1);

namespace SiteProbe\Http;

interface HttpTransportInterface
{
    /**
     * Perform a single HTTP request WITHOUT automatically following redirects.
     *
     * @param array<string, string> $headers
     */
    public function send(
        string $method,
        string $url,
        array $headers = [],
        float $timeoutSeconds = 10.0,
    ): HttpResponse;
}
