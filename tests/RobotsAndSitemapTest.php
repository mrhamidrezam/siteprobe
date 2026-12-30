<?php

declare(strict_types=1);

namespace SiteProbe\Tests;

use SiteProbe\Crawl\RobotsParser;
use SiteProbe\Crawl\SitemapParser;

final class RobotsAndSitemapTest extends TestCase
{
    public function testRobotsRfc9309LongestMatchWildcardsAndAllowTieBreaker(): void
    {
        $robotsTxt = "\xEF\xBB\xBF" . <<<'TXT'
# Global crawler rules
User-agent: *
Disallow: /admin/
Allow: /admin/public/
Disallow: /private/*.pdf$
Disallow: /exact$
Allow: /exact$
Crawl-delay: 2.5

User-agent: Googlebot
Disallow: /no-google/

Sitemap: https://example.com/sitemap.xml
Sitemap: https://example.com/sitemap-news.xml
TXT;

        $policy = (new RobotsParser())->parse($robotsTxt);

        $this->assertFalse($policy->isAllowed('/admin/users'));
        $this->assertTrue($policy->isAllowed('/admin/public/status'));
        $this->assertFalse($policy->isAllowed('/private/docs/report.pdf'));
        $this->assertTrue($policy->isAllowed('/private/docs/report.pdf.html'));
        $this->assertTrue($policy->isAllowed('/exact')); // Allow wins tie-breaker!
        $this->assertSame(2.5, $policy->crawlDelay('*'));

        // Specific Googlebot group overrides wildcard *
        $this->assertTrue($policy->isAllowed('/admin/users', 'Googlebot/2.1'));
        $this->assertFalse($policy->isAllowed('https://example.com/no-google/secret', 'Googlebot/2.1'));
        $this->assertSame(2, count($policy->sitemaps));
    }

    public function testSitemapUrlsetAndValidationIssues(): void
    {
        $xml = <<<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://example.com/</loc>
    <lastmod>2026-12-30</lastmod>
    <changefreq>daily</changefreq>
    <priority>1.0</priority>
  </url>
  <url>
    <loc>http://example.com/legacy</loc>
    <lastmod>not-a-date</lastmod>
    <priority>1.5</priority>
  </url>
  <url>
    <loc>https://example.com/</loc>
  </url>
</urlset>
XML;

        $report = (new SitemapParser())->parse($xml);

        $this->assertSame('urlset', $report->type);
        $this->assertSame(3, $report->urlCount);
        $this->assertFalse($report->isValid);
        $this->assertSame(['https://example.com/'], $report->duplicateUrls);
        $this->assertSame(['http://example.com/legacy'], $report->nonHttpsUrls);
        $this->assertGreaterThanOrEqual(4, count($report->issues));
    }

    public function testSitemapIndexValid(): void
    {
        $xml = <<<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://example.com/sitemap-posts.xml</loc></sitemap>
  <sitemap><loc>https://example.com/sitemap-pages.xml</loc></sitemap>
</sitemapindex>
XML;

        $report = (new SitemapParser())->parse($xml);

        $this->assertSame('sitemapindex', $report->type);
        $this->assertTrue($report->isValid);
        $this->assertSame(2, $report->childSitemapCount);
    }

    public function testMalformedSitemapXmlHandledGracefully(): void
    {
        $report = (new SitemapParser())->parse('<urlset><unclosed>');
        $this->assertSame('invalid', $report->type);
        $this->assertFalse($report->isValid);
    }
}
