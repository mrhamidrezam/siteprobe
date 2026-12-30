<?php

declare(strict_types=1);

namespace SiteProbe\Seo;

final class SeoReport
{
    public int $h1Count {
        get => count(array_filter($this->headings, static fn (HeadingNode $h): bool => $h->level === 1));
    }

    public bool $isIndexable {
        get => !array_any(
            $this->robotsDirectives,
            static fn (string $d): bool => in_array(strtolower($d), ['noindex', 'none'], true)
        );
    }

    public bool $hasCompleteOpenGraph {
        get => isset($this->openGraph['og:title'], $this->openGraph['og:description'], $this->openGraph['og:image']);
    }

    public int $errorCount {
        get => count(array_filter($this->issues, static fn (SeoIssue $i): bool => $i->severity === 'error'));
    }

    public int $warningCount {
        get => count(array_filter($this->issues, static fn (SeoIssue $i): bool => $i->severity === 'warning'));
    }

    /**
     * @param list<string> $robotsDirectives
     * @param array<string, string> $openGraph
     * @param array<string, string> $twitterCard
     * @param array<string, string> $hreflangAlternates
     * @param list<JsonLdEntity> $jsonLd
     * @param list<HeadingNode> $headings
     * @param list<SeoIssue> $issues
     */
    public function __construct(
        public private(set) int $score,
        public private(set) ?string $title,
        public private(set) int $titleLength,
        public private(set) ?string $metaDescription,
        public private(set) int $descriptionLength,
        public private(set) ?string $canonicalUrl,
        public private(set) array $robotsDirectives,
        public private(set) ?string $lang,
        public private(set) ?string $dir,
        public private(set) ?string $charset,
        public private(set) ?string $viewport,
        public private(set) array $openGraph,
        public private(set) array $twitterCard,
        public private(set) array $hreflangAlternates,
        public private(set) array $jsonLd,
        public private(set) array $headings,
        public private(set) int $imageCount,
        public private(set) int $imagesMissingAlt,
        public private(set) int $wordCount,
        public private(set) array $issues,
    ) {
        $this->score = max(0, min(100, $this->score));
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'score' => $this->score,
            'title' => $this->title,
            'titleLength' => $this->titleLength,
            'metaDescription' => $this->metaDescription,
            'descriptionLength' => $this->descriptionLength,
            'canonicalUrl' => $this->canonicalUrl,
            'isIndexable' => $this->isIndexable,
            'robotsDirectives' => $this->robotsDirectives,
            'lang' => $this->lang,
            'dir' => $this->dir,
            'charset' => $this->charset,
            'viewport' => $this->viewport,
            'hasCompleteOpenGraph' => $this->hasCompleteOpenGraph,
            'openGraph' => $this->openGraph,
            'twitterCard' => $this->twitterCard,
            'hreflangAlternates' => $this->hreflangAlternates,
            'jsonLd' => array_map(static fn (JsonLdEntity $e): array => $e->toArray(), $this->jsonLd),
            'h1Count' => $this->h1Count,
            'headings' => array_map(static fn (HeadingNode $h): array => $h->toArray(), $this->headings),
            'imageCount' => $this->imageCount,
            'imagesMissingAlt' => $this->imagesMissingAlt,
            'wordCount' => $this->wordCount,
            'errorCount' => $this->errorCount,
            'warningCount' => $this->warningCount,
            'issues' => array_map(static fn (SeoIssue $i): array => $i->toArray(), $this->issues),
        ];
    }
}
