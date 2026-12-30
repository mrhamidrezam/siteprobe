<?php

declare(strict_types=1);

namespace SiteProbe\Tests;

use DateTimeImmutable;
use SiteProbe\Audit\BudgetPolicy;
use SiteProbe\Http\FakeHttpTransport;
use SiteProbe\Http\HttpResponse;
use SiteProbe\Security\SecurityGrade;
use SiteProbe\SiteProbe;
use SiteProbe\Tls\CertificateInfo;
use SiteProbe\Tls\FakeTlsInspector;

final class SiteAuditAndBudgetTest extends TestCase
{
    public function testFullOfflineSiteAuditAndBudgetPass(): void
    {
        $now = new DateTimeImmutable('2026-12-30T10:00:00Z');
        $html = <<<'HTML'
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Acme Cloud — Developer Infrastructure</title>
  <meta name="description" content="Reliable edge infrastructure, fast observability, and automated zero-downtime deployments for modern teams.">
  <link rel="canonical" href="https://acme.dev/">
  <meta property="og:title" content="Acme Cloud">
  <meta property="og:description" content="Developer Infrastructure">
  <meta property="og:image" content="https://acme.dev/og.png">
  <meta name="twitter:card" content="summary_large_image">
</head>
<body>
  <h1>Build resilient services at the edge</h1>
  <p>Zero downtime deployments with global telemetry and automated TLS certificates.</p>
</body>
</html>
HTML;

        $http = new FakeHttpTransport([
            'http://acme.dev/' => new HttpResponse('http://acme.dev/', 301, ['Location' => 'https://acme.dev/'], '', 18.0),
            'https://acme.dev/' => new HttpResponse(
                url: 'https://acme.dev/',
                statusCode: 200,
                headers: [
                    'Content-Type' => 'text/html; charset=utf-8',
                    'Strict-Transport-Security' => 'max-age=31536000; includeSubDomains; preload',
                    'Content-Security-Policy' => "default-src 'self'; frame-ancestors 'none'",
                    'X-Content-Type-Options' => 'nosniff',
                    'Referrer-Policy' => 'strict-origin-when-cross-origin',
                    'Permissions-Policy' => 'camera=(), microphone=()',
                    'Cross-Origin-Opener-Policy' => 'same-origin',
                ],
                body: $html,
                latencyMs: 62.0,
            ),
            'https://acme.dev/robots.txt' => new HttpResponse(
                url: 'https://acme.dev/robots.txt',
                statusCode: 200,
                headers: ['Content-Type' => 'text/plain'],
                body: "User-agent: *\nDisallow: /internal/\nSitemap: https://acme.dev/sitemap.xml\n",
                latencyMs: 12.0,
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
                validFrom: $now->modify('-15 days'),
                validTo: $now->modify('+75 days'),
                tlsProtocol: 'TLSv1.3',
                cipherName: 'TLS_AES_256_GCM_SHA384',
                referenceTime: $now,
            ),
        ]);

        $probe = new SiteProbe(http: $http, tls: $tls);
        $report = $probe->audit('http://acme.dev');

        $this->assertTrue($report->isUp);
        $this->assertTrue($report->isHttps);
        $this->assertSame(100, $report->overallScore);
        $this->assertSame(SecurityGrade::APlus, $report->overallGrade);
        $this->assertTrue($report->isUrlAllowedByRobots === true);
        $this->assertSame(['https://acme.dev/sitemap.xml'], $report->robots?->sitemaps);

        $budget = new BudgetPolicy(
            allowedStatusCodes: [200],
            maxLatencyMs: 250.0,
            maxRedirects: 2,
            requireHttps: true,
            minTlsDaysRemaining: 30,
            minSecurityGrade: SecurityGrade::A,
            minSeoScore: 90,
            requireCanonical: true,
            requireSingleH1: true,
            requireOpenGraph: true,
            requireIndexable: true,
            requireRobotsAllowed: true,
        );

        $result = $probe->evaluateBudget($report, $budget);
        $this->assertTrue($result->passed);
        $this->assertSame(0, $result->failedCount);
        $this->assertSame(13, $result->passedCount);
    }

    public function testBudgetDetectsViolations(): void
    {
        $now = new DateTimeImmutable('2026-12-30T10:00:00Z');
        $http = new FakeHttpTransport([
            'https://slow.test/' => new HttpResponse(
                url: 'https://slow.test/',
                statusCode: 200,
                headers: ['Content-Type' => 'text/html'],
                body: '<html><body><p>Minimal page</p></body></html>',
                latencyMs: 920.0,
            ),
            'https://slow.test/robots.txt' => new HttpResponse('https://slow.test/robots.txt', 200, [], "User-agent: *\nDisallow: /\n"),
        ]);

        $tls = new FakeTlsInspector([
            'slow.test' => new CertificateInfo(
                host: 'slow.test',
                port: 443,
                subjectCn: 'slow.test',
                issuerCn: 'CA',
                issuerOrg: 'CA',
                sanDomains: ['slow.test'],
                validFrom: $now->modify('-80 days'),
                validTo: $now->modify('+5 days'),
                referenceTime: $now,
            ),
        ]);

        $probe = new SiteProbe(http: $http, tls: $tls);
        $report = $probe->audit('https://slow.test/');

        $budget = new BudgetPolicy(
            maxLatencyMs: 300.0,
            minTlsDaysRemaining: 30,
            minSecurityGrade: SecurityGrade::B,
            minSeoScore: 80,
            requireCanonical: true,
            requireSingleH1: true,
            requireRobotsAllowed: true,
        );

        $result = $probe->evaluateBudget($report, $budget);
        $this->assertFalse($result->passed);
        $this->assertSame(7, $result->failedCount);
    }
}
