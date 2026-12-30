<?php

declare(strict_types=1);

namespace SiteProbe\Tests;

use DateTimeImmutable;
use SimpleXMLElement;
use SiteProbe\Audit\BudgetPolicy;
use SiteProbe\Http\FakeHttpTransport;
use SiteProbe\Http\HttpResponse;
use SiteProbe\Reporting\JsonReporter;
use SiteProbe\Reporting\JUnitReporter;
use SiteProbe\Reporting\MarkdownReporter;
use SiteProbe\Reporting\TerminalReporter;
use SiteProbe\Security\SecurityGrade;
use SiteProbe\SiteProbe;
use SiteProbe\Tls\CertificateInfo;
use SiteProbe\Tls\FakeTlsInspector;

final class ReportersAndCliTest extends TestCase
{
    public function testJsonMarkdownJUnitAndTerminalReporters(): void
    {
        $now = new DateTimeImmutable('2026-12-30T10:00:00Z');
        $http = new FakeHttpTransport([
            'https://report.test/' => new HttpResponse(
                url: 'https://report.test/',
                statusCode: 200,
                headers: [
                    'Content-Type' => 'text/html; charset=utf-8',
                    'Strict-Transport-Security' => 'max-age=31536000; includeSubDomains',
                    'X-Content-Type-Options' => 'nosniff',
                ],
                body: '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Report Test Page Title</title></head><body><h1>Hello</h1></body></html>',
                latencyMs: 120.0,
            ),
            'https://report.test/robots.txt' => new HttpResponse('https://report.test/robots.txt', 404),
        ]);

        $tls = new FakeTlsInspector([
            'report.test' => new CertificateInfo(
                host: 'report.test',
                port: 443,
                subjectCn: 'report.test',
                issuerCn: 'CA',
                issuerOrg: 'Demo CA',
                sanDomains: ['report.test'],
                validFrom: $now->modify('-10 days'),
                validTo: $now->modify('+80 days'),
                referenceTime: $now,
            ),
        ]);

        $probe = new SiteProbe(http: $http, tls: $tls);
        $report = $probe->audit('https://report.test/');
        $assertions = $probe->evaluateBudget($report, new BudgetPolicy(
            maxLatencyMs: 500.0,
            minSecurityGrade: SecurityGrade::A, // intentionally fails
            requireSingleH1: true,
        ));

        // JSON
        $json = (new JsonReporter())->render($report, $assertions);
        $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame('https://report.test/', $decoded['finalUrl']);
        $this->assertFalse($decoded['assertions']['passed']);

        // Markdown
        $md = (new MarkdownReporter())->render($report, $assertions);
        $this->assertContains('# SiteProbe Audit Report', $md);
        $this->assertContains('## SLA & Quality Gate — FAILED', $md);

        // JUnit XML must be valid XML with 1 failure
        $junitXml = (new JUnitReporter())->render($report, $assertions);
        $parsedXml = new SimpleXMLElement($junitXml);
        $this->assertSame('1', (string) $parsedXml['failures']);
        $this->assertSame('5', (string) $parsedXml['tests']);

        // Terminal plain output (no ANSI)
        $term = (new TerminalReporter())->render($report, $assertions, ansi: false);
        $this->assertContains('SiteProbe Audit https://report.test/', $term);
        $this->assertContains('[FAIL] security.headers_grade', $term);
    }

    public function testCliOfflineSubcommands(): void
    {
        $bin = realpath(__DIR__ . '/../bin/siteprobe');
        $this->assertTrue(is_string($bin) && is_file($bin));

        // --version
        $versionOut = $this->runCli([$bin, '--version'], $code);
        $this->assertSame(0, $code);
        $this->assertContains('SiteProbe 0.1.0', $versionOut);

        // Temp fixtures for seo, robots, sitemap
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'siteprobe_cli_' . bin2hex(random_bytes(4));
        mkdir($tmpDir, 0777, true);

        try {
            $htmlFile = $tmpDir . DIRECTORY_SEPARATOR . 'page.html';
            file_put_contents($htmlFile, '<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><title>تست خط فرمان</title></head><body><h1>سلام</h1></body></html>');

            $seoOut = $this->runCli([$bin, 'seo', $htmlFile, '--format=json'], $seoCode);
            $this->assertSame(0, $seoCode);
            $seoJson = json_decode($seoOut, true, 512, JSON_THROW_ON_ERROR);
            $this->assertSame('تست خط فرمان', $seoJson['title']);
            $this->assertSame(12, $seoJson['titleLength']);

            $robotsFile = $tmpDir . DIRECTORY_SEPARATOR . 'robots.txt';
            file_put_contents($robotsFile, "User-agent: *\nDisallow: /secret/\nAllow: /secret/docs/\n");

            $robotsOut = $this->runCli([$bin, 'robots', $robotsFile, '--test-path=/secret/panel', '--format=json'], $robotsCode);
            $this->assertSame(0, $robotsCode);
            $robotsJson = json_decode($robotsOut, true, 512, JSON_THROW_ON_ERROR);
            $this->assertFalse($robotsJson['evaluation']['allowed']);

            $sitemapFile = $tmpDir . DIRECTORY_SEPARATOR . 'sitemap.xml';
            file_put_contents($sitemapFile, '<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/</loc></url></urlset>');

            $sitemapOut = $this->runCli([$bin, 'sitemap', $sitemapFile, '--format=json'], $sitemapCode);
            $this->assertSame(0, $sitemapCode);
            $sitemapJson = json_decode($sitemapOut, true, 512, JSON_THROW_ON_ERROR);
            $this->assertTrue($sitemapJson['isValid']);
            $this->assertSame(1, $sitemapJson['urlCount']);
        } finally {
            foreach (glob($tmpDir . DIRECTORY_SEPARATOR . '*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($tmpDir);
        }
    }

    /**
     * @param list<string> $args
     */
    private function runCli(array $args, ?int &$exitCode = null): string
    {
        $cmd = array_merge([PHP_BINARY], $args);
        $descriptors = [
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $proc = proc_open($cmd, $descriptors, $pipes);
        if (!is_resource($proc)) {
            throw new \RuntimeException('Failed to spawn CLI process.');
        }

        $stdout = stream_get_contents($pipes[1]) ?: '';
        $stderr = stream_get_contents($pipes[2]) ?: '';
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($proc);

        return $stdout !== '' ? $stdout : $stderr;
    }
}
