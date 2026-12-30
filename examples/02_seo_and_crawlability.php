<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/autoload.php';

use SiteProbe\SiteProbe;

$probe = new SiteProbe();

// 1. HTML5 UTF-8 & Persian/RTL SEO analysis (true Unicode character lengths)
$html = <<<'HTML'
<!DOCTYPE html>
<html lang="fa-IR" dir="rtl">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>مرجع تخصصی پایش سرور و سئو فنی</title>
  <meta name="description" content="ممیزی کامل امنیت، گواهی SSL، زنجیره ریدایرکت و استانداردهای سئو برای وب‌سایت‌های فارسی و بین‌المللی.">
  <link rel="canonical" href="/seo-audit">
  <meta property="og:title" content="پایش سرور و سئو فنی">
  <meta property="og:description" content="ابزار سریع و بدون وابستگی برای PHP 8.4">
  <meta property="og:image" content="https://example.ir/cover.png">
  <meta name="twitter:card" content="summary_large_image">
</head>
<body>
  <h1>پایش هوشمند وب‌سایت و سئو</h1>
  <p>تحلیل دقیق متادیتای HTML5 با پشتیبانی کامل از زبان فارسی و ساختار RTL.</p>
</body>
</html>
HTML;

$seo = $probe->analyzeHtml($html, 'https://example.ir/seo-audit');
echo sprintf("SEO Score: %d/100 | Title (%d chars): %s | Dir: %s\n", $seo->score, $seo->titleLength, $seo->title, $seo->dir);

// 2. RFC 9309 robots.txt policy evaluation
$robots = $probe->parseRobots(<<<'TXT'
User-agent: *
Disallow: /admin/
Allow: /admin/health
Sitemap: https://example.ir/sitemap.xml
TXT);

echo sprintf("Robots /admin/panel:  %s\n", $robots->isAllowed('/admin/panel') ? 'ALLOWED' : 'DISALLOWED');
echo sprintf("Robots /admin/health: %s\n", $robots->isAllowed('/admin/health') ? 'ALLOWED' : 'DISALLOWED');

// 3. Sitemap XML validation
$sitemap = $probe->parseSitemap(<<<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.ir/</loc><lastmod>2026-12-30</lastmod><priority>1.0</priority></url>
  <url><loc>https://example.ir/seo-audit</loc><lastmod>2026-12-30</lastmod><priority>0.8</priority></url>
</urlset>
XML);

echo sprintf("Sitemap valid: %s | URLs: %d\n", $sitemap->isValid ? 'YES' : 'NO', $sitemap->urlCount);
