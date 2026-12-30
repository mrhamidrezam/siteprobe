<?php

declare(strict_types=1);

namespace SiteProbe\Crawl;

final readonly class SitemapEntry
{
    public function __construct(
        public string $loc,
        public ?string $lastmod = null,
        public ?string $changefreq = null,
        public ?float $priority = null,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'loc' => $this->loc,
            'lastmod' => $this->lastmod,
            'changefreq' => $this->changefreq,
            'priority' => $this->priority,
        ];
    }
}
