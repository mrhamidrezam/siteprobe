<?php

declare(strict_types=1);

namespace SiteProbe\Crawl;

use SimpleXMLElement;

/**
 * Sitemap XML (urlset & sitemapindex) parser and protocol validator.
 * Uses LIBXML_NONET to prevent external entity / SSRF attacks.
 */
final class SitemapParser
{
    public const int MAX_PROTOCOL_URLS = 50_000;

    public function parse(string $xml): SitemapReport
    {
        $trimmed = trim($xml);
        if ($trimmed === '') {
            return new SitemapReport(type: 'invalid', issues: ['Sitemap XML is empty.']);
        }

        $previousErrors = libxml_use_internal_errors(true);
        libxml_clear_errors();

        try {
            $root = simplexml_load_string($trimmed, SimpleXMLElement::class, LIBXML_NONET | LIBXML_NOCDATA);
            $xmlErrors = libxml_get_errors();
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previousErrors);
        }

        if ($root === false) {
            $firstErr = $xmlErrors[0]->message ?? 'Malformed XML document.';
            return new SitemapReport(
                type: 'invalid',
                issues: [sprintf('XML parse failure: %s', trim($firstErr))],
            );
        }

        $rootName = strtolower($root->getName());
        if ($rootName === 'sitemapindex') {
            return $this->parseSitemapIndex($root);
        }
        if ($rootName === 'urlset') {
            return $this->parseUrlSet($root);
        }

        return new SitemapReport(
            type: 'invalid',
            issues: [sprintf('Unexpected root XML element <%s>; expected <urlset> or <sitemapindex>.', $root->getName())],
        );
    }

    private function parseSitemapIndex(SimpleXMLElement $root): SitemapReport
    {
        $childSitemaps = [];
        $seen = [];
        $duplicates = [];
        $nonHttps = [];
        $issues = [];

        foreach ($this->childrenByLocalName($root, 'sitemap') as $node) {
            $loc = trim($this->childText($node, 'loc') ?? '');
            if ($loc === '') {
                $issues[] = 'Found <sitemap> entry missing <loc>.';
                continue;
            }
            if (isset($seen[$loc])) {
                $duplicates[] = $loc;
            } else {
                $seen[$loc] = true;
            }
            if (str_starts_with(strtolower($loc), 'http://')) {
                $nonHttps[] = $loc;
            }
            $childSitemaps[] = $loc;
        }

        if ($childSitemaps === []) {
            $issues[] = 'Sitemap index contains zero <sitemap> entries.';
        }
        if ($duplicates !== []) {
            $issues[] = sprintf('Found %d duplicate child sitemap URL(s).', count($duplicates));
        }
        if ($nonHttps !== []) {
            $issues[] = sprintf('Found %d non-HTTPS child sitemap URL(s).', count($nonHttps));
        }

        return new SitemapReport(
            type: 'sitemapindex',
            childSitemaps: $childSitemaps,
            duplicateUrls: array_values(array_unique($duplicates)),
            nonHttpsUrls: array_values(array_unique($nonHttps)),
            issues: $issues,
        );
    }

    private function parseUrlSet(SimpleXMLElement $root): SitemapReport
    {
        $entries = [];
        $seen = [];
        $duplicates = [];
        $nonHttps = [];
        $issues = [];

        foreach ($this->childrenByLocalName($root, 'url') as $node) {
            $loc = trim($this->childText($node, 'loc') ?? '');
            if ($loc === '') {
                $issues[] = 'Found <url> entry missing <loc>.';
                continue;
            }
            if (filter_var($loc, FILTER_VALIDATE_URL) === false) {
                $issues[] = sprintf('Invalid URL in <loc>: "%s".', $loc);
            }
            if (isset($seen[$loc])) {
                $duplicates[] = $loc;
            } else {
                $seen[$loc] = true;
            }
            if (str_starts_with(strtolower($loc), 'http://')) {
                $nonHttps[] = $loc;
            }

            $lastmod = $this->childText($node, 'lastmod');
            if ($lastmod !== null && !$this->isValidW3cDate($lastmod)) {
                $issues[] = sprintf('Invalid W3C <lastmod> date "%s" for %s.', $lastmod, $loc);
            }

            $changefreq = $this->childText($node, 'changefreq');
            $priorityRaw = $this->childText($node, 'priority');
            $priority = null;
            if ($priorityRaw !== null) {
                if (!is_numeric($priorityRaw) || (float) $priorityRaw < 0.0 || (float) $priorityRaw > 1.0) {
                    $issues[] = sprintf('Out-of-range <priority> "%s" for %s (must be 0.0-1.0).', $priorityRaw, $loc);
                } else {
                    $priority = (float) $priorityRaw;
                }
            }

            $entries[] = new SitemapEntry(
                loc: $loc,
                lastmod: $lastmod,
                changefreq: $changefreq,
                priority: $priority,
            );
        }

        if ($entries === []) {
            $issues[] = 'Sitemap <urlset> contains zero <url> entries.';
        }
        if (count($entries) > self::MAX_PROTOCOL_URLS) {
            $issues[] = sprintf('Sitemap exceeds protocol limit of %d URLs (%d found).', self::MAX_PROTOCOL_URLS, count($entries));
        }
        if ($duplicates !== []) {
            $issues[] = sprintf('Found %d duplicate <loc> URL(s) in sitemap.', count($duplicates));
        }
        if ($nonHttps !== []) {
            $issues[] = sprintf('Found %d non-HTTPS <loc> URL(s) in sitemap.', count($nonHttps));
        }

        return new SitemapReport(
            type: 'urlset',
            entries: $entries,
            duplicateUrls: array_values(array_unique($duplicates)),
            nonHttpsUrls: array_values(array_unique($nonHttps)),
            issues: $issues,
        );
    }

    /**
     * Namespace-agnostic child lookup.
     *
     * @return list<SimpleXMLElement>
     */
    private function childrenByLocalName(SimpleXMLElement $parent, string $localName): array
    {
        $matches = [];
        $docNamespaces = $parent->getDocNamespaces(true);

        if ($docNamespaces === []) {
            $uris = [''];
        } else {
            $uris = array_values($docNamespaces);
            if (!array_key_exists('', $docNamespaces)) {
                $uris[] = '';
            }
            $uris = array_values(array_unique($uris));
        }

        foreach ($uris as $ns) {
            foreach ($parent->children($ns) as $child) {
                if (strtolower($child->getName()) === $localName) {
                    $matches[] = $child;
                }
            }
        }

        return $matches;
    }

    private function childText(SimpleXMLElement $parent, string $localName): ?string
    {
        $nodes = $this->childrenByLocalName($parent, $localName);
        if ($nodes === []) {
            return null;
        }
        $text = trim((string) $nodes[0]);
        return $text === '' ? null : $text;
    }

    private function isValidW3cDate(string $value): bool
    {
        // Supports YYYY, YYYY-MM, YYYY-MM-DD, or full ISO-8601 datetime with timezone
        return preg_match('/^\d{4}(-\d{2}(-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+\-]\d{2}:\d{2}))?)?)?$/', $value) === 1;
    }
}
