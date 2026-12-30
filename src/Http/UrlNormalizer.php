<?php

declare(strict_types=1);

namespace SiteProbe\Http;

use SiteProbe\Exceptions\InvalidUrlException;

/**
 * RFC 3986 URL normalizer and relative redirect resolver.
 */
final class UrlNormalizer
{
    public static function normalize(string $rawUrl): string
    {
        $trimmed = trim($rawUrl);
        if ($trimmed === '') {
            throw new InvalidUrlException('URL cannot be empty.');
        }

        // Reject non-HTTP schemes explicitly before applying default https://
        if (preg_match('/^([a-zA-Z][a-zA-Z0-9+\-.]*):/', $trimmed, $m) === 1) {
            $scheme = strtolower($m[1]);
            if ($scheme !== 'http' && $scheme !== 'https') {
                throw new InvalidUrlException(sprintf('Unsupported URL scheme "%s". Only http and https are allowed.', $scheme));
            }
            if (!str_starts_with(strtolower($trimmed), $scheme . '://')) {
                throw new InvalidUrlException(sprintf('Malformed URL "%s": expected "://" after scheme.', $trimmed));
            }
        } elseif (str_starts_with($trimmed, '//')) {
            $trimmed = 'https:' . $trimmed;
        } else {
            $trimmed = 'https://' . $trimmed;
        }

        $parts = parse_url($trimmed);
        if ($parts === false || empty($parts['host']) || empty($parts['scheme'])) {
            throw new InvalidUrlException(sprintf('Invalid URL: "%s".', $rawUrl));
        }

        $scheme = strtolower($parts['scheme']);
        $host = strtolower($parts['host']);

        if (preg_match('/\s/', $host) === 1) {
            throw new InvalidUrlException(sprintf('Invalid host "%s" in URL "%s".', $host, $rawUrl));
        }

        $port = isset($parts['port']) ? (int) $parts['port'] : null;
        if ($port !== null && ($port < 1 || $port > 65535)) {
            throw new InvalidUrlException(sprintf('Invalid port %d in URL "%s".', $port, $rawUrl));
        }

        $isDefaultPort = ($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443);
        $portSegment = ($port !== null && !$isDefaultPort) ? ':' . $port : '';

        $path = $parts['path'] ?? '/';
        if ($path === '') {
            $path = '/';
        }
        $path = self::removeDotSegments($path);

        $query = isset($parts['query']) && $parts['query'] !== '' ? '?' . $parts['query'] : '';

        return sprintf('%s://%s%s%s%s', $scheme, $host, $portSegment, $path, $query);
    }

    /**
     * Resolve a Location header or relative href against a normalized base URL (RFC 3986 §5.2).
     */
    public static function resolve(string $baseUrl, string $reference): string
    {
        $base = self::normalize($baseUrl);
        $ref = trim($reference);

        if ($ref === '') {
            return $base;
        }

        // Strip fragment first
        $hashPos = strpos($ref, '#');
        if ($hashPos !== false) {
            $ref = substr($ref, 0, $hashPos);
            if ($ref === '') {
                return $base;
            }
        }

        if (preg_match('/^[a-zA-Z][a-zA-Z0-9+\-.]*:/', $ref) === 1) {
            return self::normalize($ref);
        }

        $baseParts = parse_url($base);
        $scheme = strtolower((string) ($baseParts['scheme'] ?? 'https'));

        if (str_starts_with($ref, '//')) {
            return self::normalize($scheme . ':' . $ref);
        }

        $origin = self::extractOrigin($base);

        if (str_starts_with($ref, '/')) {
            return self::normalize($origin . $ref);
        }

        $basePath = (string) ($baseParts['path'] ?? '/');
        if (str_starts_with($ref, '?')) {
            return self::normalize($origin . $basePath . $ref);
        }

        $dir = substr($basePath, 0, (int) strrpos($basePath, '/') + 1);
        if ($dir === '') {
            $dir = '/';
        }

        return self::normalize($origin . $dir . $ref);
    }

    public static function extractOrigin(string $url): string
    {
        $normalized = self::normalize($url);
        $parts = parse_url($normalized);
        $scheme = strtolower((string) ($parts['scheme'] ?? 'https'));
        $host = strtolower((string) ($parts['host'] ?? ''));
        $port = isset($parts['port']) ? ':' . $parts['port'] : '';

        return sprintf('%s://%s%s', $scheme, $host, $port);
    }

    public static function extractScheme(string $url): string
    {
        $parts = parse_url(self::normalize($url));
        return strtolower((string) ($parts['scheme'] ?? 'https'));
    }

    public static function extractHost(string $url): string
    {
        $parts = parse_url(self::normalize($url));
        $host = strtolower((string) ($parts['host'] ?? ''));
        return trim($host, '[]');
    }

    public static function extractPort(string $url): int
    {
        $parts = parse_url(self::normalize($url));
        if (isset($parts['port'])) {
            return (int) $parts['port'];
        }
        return strtolower((string) ($parts['scheme'] ?? 'https')) === 'https' ? 443 : 80;
    }

    public static function extractPathAndQuery(string $url): string
    {
        $parts = parse_url(self::normalize($url));
        $path = (string) ($parts['path'] ?? '/');
        $query = isset($parts['query']) && $parts['query'] !== '' ? '?' . $parts['query'] : '';
        return $path . $query;
    }

    public static function removeDotSegments(string $path): string
    {
        $segments = explode('/', $path);
        $output = [];

        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }
            if ($segment === '..') {
                array_pop($output);
                continue;
            }
            $output[] = $segment;
        }

        $trailingSlash = str_ends_with($path, '/') || str_ends_with($path, '/.') || str_ends_with($path, '/..');
        $result = '/' . implode('/', $output);
        if ($trailingSlash && $result !== '/') {
            $result .= '/';
        }

        return $result;
    }
}
