<?php

declare(strict_types=1);

namespace SiteProbe\Tests;

use SiteProbe\Seo\HtmlSeoAnalyzer;

final class HtmlSeoAnalyzerTest extends TestCase
{
    public function testPersianRtlHtml5DocumentUtf8CharacterMetrics(): void
    {
        // Title is 35 Unicode characters (63 UTF-8 bytes!) — must NOT trigger title_too_long!
        $html = <<<'HTML'
<!DOCTYPE html>
<html lang="fa-IR" dir="rtl">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>راهنمای جامع معماری وب و امنیت سرور</title>
  <meta name="description" content="آموزش عملی بهینه‌سازی سرعت وب‌سایت، بررسی گواهی SSL و ممیزی حرفه‌ای تگ‌های سئو با ابزار مدرن SiteProbe.">
  <link rel="canonical" href="/guides/web-security">
  <link rel="alternate" hreflang="fa" href="https://example.ir/guides/web-security">
  <link rel="alternate" hreflang="en" href="https://example.ir/en/guides/web-security">
  <meta property="og:title" content="راهنمای امنیت وب">
  <meta property="og:description" content="ممیزی کامل امنیت و سئو">
  <meta property="og:image" content="https://example.ir/og.png">
  <meta name="twitter:card" content="summary_large_image">
  <script type="application/ld+json">
    {"@context":"https://schema.org","@graph":[{"@type":"Article","headline":"امنیت وب"},{"@type":"Organization","name":"Example"}]}
  </script>
</head>
<body>
  <h1>راهنمای جامع معماری وب</h1>
  <h2>بررسی هدرهای امنیتی</h2>
  <p>این یک متن نمونه فارسی برای شمارش دقیق کلمات یونیکد است.</p>
  <img src="/banner.jpg" alt="بنر امنیت وب">
  <img src="/divider.svg" alt="">
  <script>console.log("ignored script words should not be counted");</script>
</body>
</html>
HTML;

        $report = (new HtmlSeoAnalyzer())->analyze($html, 'https://example.ir/guides/web-security');

        $this->assertSame(100, $report->score);
        $this->assertSame(35, $report->titleLength);
        $this->assertSame('fa-IR', $report->lang);
        $this->assertSame('rtl', $report->dir);
        $this->assertSame('https://example.ir/guides/web-security', $report->canonicalUrl);
        $this->assertTrue($report->hasCompleteOpenGraph);
        $this->assertTrue($report->isIndexable);
        $this->assertSame(1, $report->h1Count);
        $this->assertSame(2, $report->imageCount);
        $this->assertSame(0, $report->imagesMissingAlt); // empty alt="" is valid WCAG decorative alt
        $this->assertSame(['Article', 'Organization'], $report->jsonLd[0]->types);
        $this->assertSame(2, count($report->hreflangAlternates));
        $this->assertGreaterThanOrEqual(15, $report->wordCount);
    }

    public function testDetectsSeoErrorsRtlWarningInvalidJsonLdAndXRobotsHeader(): void
    {
        $html = <<<'HTML'
<!DOCTYPE html>
<html lang="fa">
<head>
  <title>کوتاه</title>
  <script type="application/ld+json">{bad json</script>
</head>
<body>
  <h3>بدون تیتر یک</h3>
  <img src="/a.png">
</body>
</html>
HTML;

        $report = (new HtmlSeoAnalyzer())->analyze($html, 'https://bad.example.ir/', ['googlebot: noindex, nofollow']);
        $codes = array_map(static fn ($i): string => $i->code, $report->issues);

        $this->assertFalse($report->isIndexable);
        $this->assertTrue(in_array('rtl_dir_missing', $codes, true));
        $this->assertTrue(in_array('title_too_short', $codes, true));
        $this->assertTrue(in_array('description_missing', $codes, true));
        $this->assertTrue(in_array('canonical_missing', $codes, true));
        $this->assertTrue(in_array('h1_missing', $codes, true));
        $this->assertTrue(in_array('jsonld_invalid', $codes, true));
        $this->assertTrue(in_array('images_missing_alt', $codes, true));
        $this->assertSame(1, $report->imagesMissingAlt);
        $this->assertTrue($report->score < 50);
    }
}
