<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/autoload.php';

use SiteProbe\Audit\BudgetPolicy;
use SiteProbe\Http\FakeHttpTransport;
use SiteProbe\Http\HttpResponse;
use SiteProbe\Reporting\JUnitReporter;
use SiteProbe\Reporting\MarkdownReporter;
use SiteProbe\Security\SecurityGrade;
use SiteProbe\SiteProbe;
use SiteProbe\Tls\CertificateInfo;
use SiteProbe\Tls\FakeTlsInspector;

$now = new DateTimeImmutable('2026-12-30T10:00:00Z');

$http = new FakeHttpTransport([
    'https://shop.example.com/' => new HttpResponse(
        url: 'https://shop.example.com/',
        statusCode: 200,
        headers: [
            'Content-Type' => 'text/html; charset=utf-8',
            'Strict-Transport-Security' => 'max-age=31536000; includeSubDomains',
            'Content-Security-Policy' => "default-src 'self'; frame-ancestors 'none'",
            'X-Content-Type-Options' => 'nosniff',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'Permissions-Policy' => 'camera=(), microphone=()',
            'Cross-Origin-Opener-Policy' => 'same-origin',
        ],
        body: '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Example Storefront Catalog</title><meta name="description" content="Production storefront monitored continuously by SiteProbe CI quality gates."><link rel="canonical" href="https://shop.example.com/"><meta property="og:title" content="Store"><meta property="og:description" content="Catalog"><meta property="og:image" content="https://shop.example.com/og.png"><meta name="twitter:card" content="summary"></head><body><h1>Storefront</h1></body></html>',
        latencyMs: 94.5,
    ),
    'https://shop.example.com/robots.txt' => new HttpResponse('https://shop.example.com/robots.txt', 200, [], "User-agent: *\nAllow: /\n"),
]);

$tls = new FakeTlsInspector([
    'shop.example.com' => new CertificateInfo(
        host: 'shop.example.com',
        port: 443,
        subjectCn: 'shop.example.com',
        issuerCn: 'R11',
        issuerOrg: "Let's Encrypt",
        sanDomains: ['shop.example.com'],
        validFrom: $now->modify('-10 days'),
        validTo: $now->modify('+80 days'),
        tlsProtocol: 'TLSv1.3',
        referenceTime: $now,
    ),
]);

$probe = new SiteProbe(http: $http, tls: $tls);
$report = $probe->audit('https://shop.example.com/');

$budget = new BudgetPolicy(
    allowedStatusCodes: [200],
    maxLatencyMs: 300.0,
    requireHttps: true,
    minTlsDaysRemaining: 30,
    minSecurityGrade: SecurityGrade::A,
    minSeoScore: 90,
    requireCanonical: true,
    requireSingleH1: true,
    requireOpenGraph: true,
);

$assertions = $probe->evaluateBudget($report, $budget);

echo "=== Markdown Summary ===\n";
echo (new MarkdownReporter())->render($report, $assertions) . "\n";

echo "=== JUnit XML ===\n";
echo (new JUnitReporter())->render($report, $assertions);
