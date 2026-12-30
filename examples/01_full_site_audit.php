<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/autoload.php';

use SiteProbe\Http\FakeHttpTransport;
use SiteProbe\Http\HttpResponse;
use SiteProbe\Reporting\TerminalReporter;
use SiteProbe\SiteProbe;
use SiteProbe\Tls\CertificateInfo;
use SiteProbe\Tls\FakeTlsInspector;

// Offline deterministic full-site audit demo (replace Fake* with defaults for live websites)
$now = new DateTimeImmutable('2026-12-30T10:00:00Z');

$http = new FakeHttpTransport([
    'http://acme.dev/' => new HttpResponse(
        url: 'http://acme.dev/',
        statusCode: 301,
        headers: ['Location' => 'https://acme.dev/'],
        latencyMs: 21.4,
    ),
    'https://acme.dev/' => new HttpResponse(
        url: 'https://acme.dev/',
        statusCode: 200,
        headers: [
            'Content-Type' => 'text/html; charset=utf-8',
            'Strict-Transport-Security' => 'max-age=63072000; includeSubDomains; preload',
            'Content-Security-Policy' => "default-src 'self'; frame-ancestors 'none'",
            'X-Content-Type-Options' => 'nosniff',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'Permissions-Policy' => 'camera=(), microphone=(), geolocation=()',
            'Cross-Origin-Opener-Policy' => 'same-origin',
        ],
        body: <<<'HTML'
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Acme Edge — Global Cloud Infrastructure</title>
  <meta name="description" content="Deploy resilient web services with automated TLS, instant edge caching, and continuous synthetic health auditing.">
  <link rel="canonical" href="https://acme.dev/">
  <meta property="og:title" content="Acme Edge">
  <meta property="og:description" content="Global Cloud Infrastructure">
  <meta property="og:image" content="https://acme.dev/og.png">
  <meta name="twitter:card" content="summary_large_image">
</head>
<body>
  <h1>Global Cloud Infrastructure</h1>
  <p>Fast edge delivery with zero-downtime rollouts and strong security defaults.</p>
</body>
</html>
HTML,
        latencyMs: 68.2,
    ),
    'https://acme.dev/robots.txt' => new HttpResponse(
        url: 'https://acme.dev/robots.txt',
        statusCode: 200,
        headers: ['Content-Type' => 'text/plain'],
        body: "User-agent: *\nDisallow: /admin/\nSitemap: https://acme.dev/sitemap.xml\n",
        latencyMs: 14.0,
    ),
]);

$tls = new FakeTlsInspector([
    'acme.dev' => new CertificateInfo(
        host: 'acme.dev',
        port: 443,
        subjectCn: 'acme.dev',
        issuerCn: 'E6',
        issuerOrg: "Let's Encrypt",
        sanDomains: ['acme.dev', 'www.acme.dev'],
        validFrom: $now->modify('-20 days'),
        validTo: $now->modify('+70 days'),
        tlsProtocol: 'TLSv1.3',
        cipherName: 'TLS_AES_256_GCM_SHA384',
        referenceTime: $now,
    ),
]);

$probe = new SiteProbe(http: $http, tls: $tls);
$report = $probe->audit('http://acme.dev');

echo (new TerminalReporter())->render($report, ansi: false);
