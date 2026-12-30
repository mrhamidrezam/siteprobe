<?php

declare(strict_types=1);

namespace SiteProbe\Http;

/**
 * Immutable HTTP response snapshot leveraging PHP 8.4 property hooks & asymmetric visibility.
 */
final class HttpResponse
{
    /** @var array<string, list<string>> */
    public private(set) array $headers;

    public bool $isSuccess {
        get => $this->statusCode >= 200 && $this->statusCode < 300;
    }

    public bool $isRedirect {
        get => in_array($this->statusCode, [301, 302, 303, 307, 308], true);
    }

    public bool $isClientError {
        get => $this->statusCode >= 400 && $this->statusCode < 500;
    }

    public bool $isServerError {
        get => $this->statusCode >= 500 && $this->statusCode < 600;
    }

    public string $contentType {
        get {
            $raw = $this->header('content-type') ?? '';
            $semi = strpos($raw, ';');
            $media = $semi === false ? $raw : substr($raw, 0, $semi);
            return strtolower(trim($media));
        }
    }

    public bool $isHtml {
        get => $this->contentType === 'text/html'
            || $this->contentType === 'application/xhtml+xml'
            || ($this->contentType === '' && stripos(ltrim($this->body), '<!doctype html') === 0);
    }

    public int $bodyBytes {
        get => strlen($this->body);
    }

    /**
     * @param array<string, string|list<string>> $headers
     */
    public function __construct(
        public private(set) string $url,
        public private(set) int $statusCode,
        array $headers = [],
        public private(set) string $body = '',
        public private(set) float $latencyMs = 0.0,
        public private(set) string $protocolVersion = '1.1',
    ) {
        $normalized = [];
        foreach ($headers as $name => $value) {
            $key = strtolower(trim((string) $name));
            if ($key === '') {
                continue;
            }
            $list = is_array($value) ? array_values(array_map('strval', $value)) : [(string) $value];
            $normalized[$key] = array_merge($normalized[$key] ?? [], $list);
        }
        $this->headers = $normalized;
    }

    public function header(string $name): ?string
    {
        $values = $this->headers[strtolower(trim($name))] ?? null;
        if ($values === null || $values === []) {
            return null;
        }
        return implode(', ', $values);
    }

    /**
     * @return list<string>
     */
    public function headerValues(string $name): array
    {
        return $this->headers[strtolower(trim($name))] ?? [];
    }

    public function hasHeader(string $name): bool
    {
        return isset($this->headers[strtolower(trim($name))]);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'url' => $this->url,
            'statusCode' => $this->statusCode,
            'protocolVersion' => $this->protocolVersion,
            'contentType' => $this->contentType,
            'bodyBytes' => $this->bodyBytes,
            'latencyMs' => round($this->latencyMs, 2),
            'headers' => $this->headers,
        ];
    }
}
