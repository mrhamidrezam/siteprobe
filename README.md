# SiteProbe

[![PHP 8.4+](https://img.shields.io/badge/PHP-8.4%2B-777BB4?style=flat-square&logo=php&logoColor=white)](https://www.php.net/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-10b981?style=flat-square)](#)
[![CI](https://img.shields.io/github/actions/workflow/status/mrhamidrezam/siteprobe/ci.yml?style=flat-square&label=CI)](https://github.com/mrhamidrezam/siteprobe/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-0ea5e9?style=flat-square)](LICENSE)

**SiteProbe** is a zero-dependency website uptime, redirect-chain, SSL/TLS certificate, HTTP security headers, RFC 9309 `robots.txt`, `sitemap.xml`, and HTML5 SEO/OpenGraph auditor for **PHP 8.4+**.

Designed as both an ergonomic Composer library and a standalone CLI for DevOps engineers, agencies, and CI/CD pipelines—built natively on modern PHP 8.4 capabilities (`\Dom\HTMLDocument`, property hooks, asymmetric visibility, `array_any`/`array_all`, and `http_get_last_response_headers()`) with **zero external dependencies**.

---

## Why SiteProbe?

- **Redirect Chain & Uptime Diagnostics** — Manually traces every HTTP hop (`301`/`302`/`303`/`307`/`308`) with RFC 3986 relative resolution, per-hop latency, redirect-loop detection, HTTP→HTTPS upgrade verification, and HTTPS→HTTP downgrade alerts.
- **SSL/TLS Certificate Inspector** — Captures X.509 peer certificates over SNI, validates RFC 6125 single-label wildcards (`*.example.com`), extracts SANs, TLS protocol/cipher, days remaining, self-signed & expiry states.
- **OWASP-Aligned HTTP Security Headers Auditor** — Grades responses `A+` through `F` across HSTS (`max-age`, `includeSubDomains`, `preload`), CSP directive hygiene, clickjacking (`frame-ancestors` or `X-Frame-Options`), `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP, stack-leaking headers, and `Set-Cookie` hardening flags.
- **HTML5 UTF-8 & RTL-Aware SEO Analyzer** — Powered by PHP 8.4's native HTML5 `\Dom\HTMLDocument`. Measures `<title>` and `<meta name="description">` in **true UTF-8 character counts** (accurate for Persian, Arabic, CJK, and emoji instead of broken byte counts), validates `dir="rtl"` for RTL locales, resolves canonicals & `hreflang`, inspects OpenGraph/Twitter Cards, parses JSON-LD (`@graph` & syntax errors), checks heading outlines (`H1`–`H6`), and distinguishes WCAG decorative `alt=""` from missing `alt`.
- **RFC 9309 `robots.txt` & `sitemap.xml` Validators** — Full longest-match precedence, `*`/`$` wildcards, Allow-wins tie-breaking, `Crawl-delay`, `<urlset>` & `<sitemapindex>` validation with `LIBXML_NONET` XXE protection.
- **CI/CD SLA Budgets & Multi-Format Reporters** — Enforce latency, status, TLS expiry, security grade, and SEO gates that exit non-zero in CI, exporting to **Terminal**, **JSON**, **GitHub-Flavored Markdown**, or **JUnit XML**.
- **100% Deterministic Offline Testing** — Ships with `FakeHttpTransport` and `FakeTlsInspector` so unit tests and staging simulations never flake on external networks.

---

## Architecture

```mermaid
flowchart LR
    Target["Target URL or Local File"] --> Probe["SiteProbe Facade"]
    Probe --> HTTP["HttpTransportInterface (Native / Fake)"]
    Probe --> TLS["TlsInspectorInterface (OpenSSL / Fake)"]
    HTTP --> Chain["RedirectChain Tracer (RFC 3986 + Loop Guard)"]
    Chain --> Sec["SecurityHeaderAuditor (A+..F, HSTS, CSP, Cookies)"]
    Chain --> SEO["HtmlSeoAnalyzer (PHP 8.4 HTML5 DOM)"]
    Chain --> Crawl["Crawlability Engine (RFC 9309 Robots + Sitemap)"]
    TLS --> Cert["CertificateInfo (SANs, Wildcards, Expiry)"]
    Chain --> Report["SiteAuditReport (Weighted Score & Grade)"]
    Sec --> Report
    SEO --> Report
    Crawl --> Report
    Cert --> Report
    Report --> Gate["BudgetPolicy SLA Gate"]
    Gate --> Out["Reporters (Terminal, JSON, Markdown, JUnit XML)"]
```

---

## Installation

Requires **PHP 8.4+**.

```bash
composer require mrhamidrezam/siteprobe
```

Or clone directly and run with zero Composer dependencies:

```bash
git clone https://github.com/mrhamidrezam/siteprobe.git
cd siteprobe
php tests/run.php
```

---

## CLI Quick Start

```bash
# Full live website audit (uptime, redirects, TLS, security headers, SEO, robots.txt)
php bin/siteprobe audit https://example.com

# Export a Markdown report for a GitHub PR comment or incident summary
php bin/siteprobe audit https://example.com --format=markdown

# CI/CD SLA quality gate with JUnit XML output (exits 1 if any rule fails)
php bin/siteprobe check https://example.com \
  --max-latency=1200 \
  --min-tls-days=30 \
  --min-security=B \
  --min-seo=80 \
  --require-https \
  --require-canonical \
  --require-h1 \
  --format=junit > siteprobe-junit.xml

# Inspect SSL/TLS certificate expiry directly
php bin/siteprobe tls example.com --warn-days=30 --format=json

# Audit a local HTML file, robots.txt, or sitemap.xml completely offline
php bin/siteprobe seo ./public/index.html --base-url=https://example.com --format=json
php bin/siteprobe robots ./public/robots.txt --test-path=/admin/users --agent=Googlebot
php bin/siteprobe sitemap ./public/sitemap.xml
```

---

## PHP 8.4+ Library Usage

### 1. End-to-End Site Audit & CI Budget Gate

```php
<?php

declare(strict_types=1);

use SiteProbe\Audit\BudgetPolicy;
use SiteProbe\Reporting\JUnitReporter;
use SiteProbe\Security\SecurityGrade;
use SiteProbe\SiteProbe;

$probe = new SiteProbe();
$report = $probe->audit('https://example.com');

echo "Grade: {$report->overallGrade->value} ({$report->overallScore}/100)\n";
echo "TLS days left: {$report->tls?->daysRemaining}\n";
echo "Security headers: {$report->security->grade->value}\n";
echo "SEO score: {$report->seo?->score}/100\n";

$budget = new BudgetPolicy(
    allowedStatusCodes: [200],
    maxLatencyMs: 800.0,
    requireHttps: true,
    minTlsDaysRemaining: 30,
    minSecurityGrade: SecurityGrade::A,
    minSeoScore: 85,
    requireCanonical: true,
    requireSingleH1: true,
    requireOpenGraph: true,
);

$assertions = $probe->evaluateBudget($report, $budget);

if (!$assertions->passed) {
    file_put_contents('junit.xml', (new JUnitReporter())->render($report, $assertions));
    exit(1);
}
```

### 2. Offline HTML5 SEO, `robots.txt` & `sitemap.xml` Inspection

```php
<?php

declare(strict_types=1);

use SiteProbe\SiteProbe;

$probe = new SiteProbe();

$seo = $probe->analyzeHtml($htmlContent, baseUrl: 'https://example.ir/blog/post');
echo "Title ({$seo->titleLength} chars): {$seo->title}\n";
echo "Canonical: {$seo->canonicalUrl}\n";

$policy = $probe->parseRobots($robotsTxt);
$canCrawl = $policy->isAllowed('/admin/public/status', 'Googlebot/2.1');

$sitemap = $probe->parseSitemap($sitemapXml);
echo "Valid: " . ($sitemap->isValid ? 'yes' : 'no') . " | URLs: {$sitemap->urlCount}\n";
```

### 3. Deterministic Offline Unit Testing

Inject `FakeHttpTransport` and `FakeTlsInspector` to test custom policies and monitoring pipelines with zero network calls:

```php
$probe = new SiteProbe(
    http: new \SiteProbe\Http\FakeHttpTransport([...]),
    tls: new \SiteProbe\Tls\FakeTlsInspector([...]),
);
```

---

## Running Tests & Examples

```bash
php tests/run.php
php examples/01_full_site_audit.php
php examples/02_seo_and_crawlability.php
php examples/03_ci_sla_gate_junit.php
```

---

## License

MIT — see [LICENSE](LICENSE) for details.
