<?php

declare(strict_types=1);

namespace SiteProbe\Crawl;

final class SitemapReport
{
    public int $urlCount {
        get => count($this->entries);
    }

    public int $childSitemapCount {
        get => count($this->childSitemaps);
    }

    public bool $isValid {
        get => $this->issues === [];
    }

    /**
     * @param list<SitemapEntry> $entries
     * @param list<string> $childSitemaps
     * @param list<string> $duplicateUrls
     * @param list<string> $nonHttpsUrls
     * @param list<string> $issues
     */
    public function __construct(
        public private(set) string $type, // urlset | sitemapindex | invalid
        public private(set) array $entries = [],
        public private(set) array $childSitemaps = [],
        public private(set) array $duplicateUrls = [],
        public private(set) array $nonHttpsUrls = [],
        public private(set) array $issues = [],
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'type' => $this->type,
            'isValid' => $this->isValid,
            'urlCount' => $this->urlCount,
            'childSitemapCount' => $this->childSitemapCount,
            'duplicateCount' => count($this->duplicateUrls),
            'nonHttpsCount' => count($this->nonHttpsUrls),
            'issues' => $this->issues,
            'childSitemaps' => $this->childSitemaps,
            'entries' => array_map(static fn (SitemapEntry $e): array => $e->toArray(), $this->entries),
        ];
    }
}
