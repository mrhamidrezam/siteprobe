<?php

declare(strict_types=1);

namespace SiteProbe\Http;

use SiteProbe\Exceptions\TransportException;

/**
 * Zero-dependency HTTP/HTTPS transport built on native PHP streams.
 * Disables automatic redirects so SiteProbe can trace every hop accurately.
 */
final readonly class NativeHttpTransport implements HttpTransportInterface
{
    public function __construct(
        private bool $verifyPeer = true,
    ) {
    }

    public function send(
        string $method,
        string $url,
        array $headers = [],
        float $timeoutSeconds = 10.0,
    ): HttpResponse {
        $normalizedUrl = UrlNormalizer::normalize($url);

        $headerLines = [];
        $hasUserAgent = false;
        $hasAccept = false;
        $hasAcceptEncoding = false;

        foreach ($headers as $key => $value) {
            $lower = strtolower($key);
            if ($lower === 'user-agent') {
                $hasUserAgent = true;
            } elseif ($lower === 'accept') {
                $hasAccept = true;
            } elseif ($lower === 'accept-encoding') {
                $hasAcceptEncoding = true;
            }
            $headerLines[] = sprintf('%s: %s', $key, $value);
        }

        if (!$hasUserAgent) {
            $headerLines[] = 'User-Agent: SiteProbe/0.1 (+https://github.com/mrhamidrezam/siteprobe)';
        }
        if (!$hasAccept) {
            $headerLines[] = 'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8';
        }
        if (!$hasAcceptEncoding && function_exists('gzdecode')) {
            $headerLines[] = 'Accept-Encoding: gzip';
        }
        $headerLines[] = 'Connection: close';

        $context = stream_context_create([
            'http' => [
                'method' => strtoupper($method),
                'header' => implode("\r\n", $headerLines) . "\r\n",
                'follow_location' => 0,
                'max_redirects' => 0,
                'ignore_errors' => true,
                'timeout' => $timeoutSeconds,
                'protocol_version' => 1.1,
            ],
            'ssl' => [
                'verify_peer' => $this->verifyPeer,
                'verify_peer_name' => $this->verifyPeer,
                'SNI_enabled' => true,
            ],
        ]);

        $started = hrtime(true);
        $errorMessage = null;
        set_error_handler(static function (int $severity, string $message) use (&$errorMessage): bool {
            $errorMessage = $message;
            return true;
        });

        try {
            $body = file_get_contents($normalizedUrl, false, $context);
            $rawHeaders = function_exists('http_get_last_response_headers')
                ? http_get_last_response_headers()
                : null;
        } finally {
            restore_error_handler();
        }

        $latencyMs = (hrtime(true) - $started) / 1_000_000;

        if ($body === false || !is_array($rawHeaders) || $rawHeaders === []) {
            throw new TransportException(sprintf(
                'HTTP request failed for %s: %s',
                $normalizedUrl,
                $errorMessage ?? 'No HTTP response received.'
            ));
        }

        [$protocolVersion, $statusCode, $parsedHeaders] = self::parseRawHeaders($rawHeaders);

        $encoding = strtolower($parsedHeaders['content-encoding'][0] ?? '');
        if ($encoding === 'gzip' && $body !== '' && function_exists('gzdecode')) {
            $decoded = @gzdecode($body);
            if ($decoded !== false) {
                $body = $decoded;
            }
        }

        return new HttpResponse(
            url: $normalizedUrl,
            statusCode: $statusCode,
            headers: $parsedHeaders,
            body: $body,
            latencyMs: $latencyMs,
            protocolVersion: $protocolVersion,
        );
    }

    /**
     * @param list<string> $rawHeaders
     * @return array{0: string, 1: int, 2: array<string, list<string>>}
     */
    public static function parseRawHeaders(array $rawHeaders): array
    {
        $protocolVersion = '1.1';
        $statusCode = 0;
        $headers = [];

        foreach ($rawHeaders as $line) {
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }
            if (preg_match('/^HTTP\/(\d+(?:\.\d+)?)\s+(\d{3})/i', $trimmed, $m) === 1) {
                $protocolVersion = $m[1];
                $statusCode = (int) $m[2];
                $headers = [];
                continue;
            }
            $colon = strpos($trimmed, ':');
            if ($colon === false) {
                continue;
            }
            $name = strtolower(trim(substr($trimmed, 0, $colon)));
            $value = trim(substr($trimmed, $colon + 1));
            if ($name !== '') {
                $headers[$name][] = $value;
            }
        }

        return [$protocolVersion, $statusCode, $headers];
    }
}
