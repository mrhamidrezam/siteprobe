<?php

declare(strict_types=1);

namespace SiteProbe\Tests;

use SiteProbe\Http\HttpResponse;
use SiteProbe\Security\SecurityGrade;
use SiteProbe\Security\SecurityHeaderAuditor;

final class SecurityHeaderAuditTest extends TestCase
{
    public function testHardenedHttpsSiteScoresAPlus(): void
    {
        $response = new HttpResponse(
            url: 'https://secure.example.com/',
            statusCode: 200,
            headers: [
                'Strict-Transport-Security' => 'max-age=63072000; includeSubDomains; preload',
                'Content-Security-Policy' => "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
                'X-Content-Type-Options' => 'nosniff',
                'Referrer-Policy' => 'strict-origin-when-cross-origin',
                'Permissions-Policy' => 'camera=(), microphone=(), geolocation=()',
                'Cross-Origin-Opener-Policy' => 'same-origin',
                'Set-Cookie' => ['__Host-sid=xyz; Path=/; Secure; HttpOnly; SameSite=Strict'],
            ],
        );

        $report = (new SecurityHeaderAuditor())->audit($response);

        $this->assertSame(100, $report->score);
        $this->assertSame(SecurityGrade::APlus, $report->grade);
        $this->assertSame(0, $report->failedCount);
        $this->assertSame(0, $report->warningCount);
        $this->assertSame(63072000, $report->hstsDetails['maxAge']);
        $this->assertTrue($report->hstsDetails['preload']);
    }

    public function testWeakHeadersLeakyStackAndInsecureCookiesPenalized(): void
    {
        $response = new HttpResponse(
            url: 'https://legacy.example.com/',
            statusCode: 200,
            headers: [
                'Strict-Transport-Security' => 'max-age=3600',
                'Content-Security-Policy' => "default-src * 'unsafe-inline' 'unsafe-eval'",
                'Server' => 'Apache/2.4.57 (Ubuntu)',
                'X-Powered-By' => 'PHP/8.4.11',
                'Referrer-Policy' => 'unsafe-url',
                'Set-Cookie' => ['session=12345; Path=/'],
            ],
        );

        $report = (new SecurityHeaderAuditor())->audit($response);

        $this->assertTrue($report->score < 60);
        $this->assertTrue(isset($report->leakyHeaders['server']));
        $this->assertTrue(isset($report->leakyHeaders['x-powered-by']));
        $this->assertGreaterThanOrEqual(2, $report->failedCount);
        $this->assertGreaterThanOrEqual(5, $report->warningCount);
    }

    public function testPlainHttpFailsTransportSecurity(): void
    {
        $report = (new SecurityHeaderAuditor())->audit([], isHttps: false);
        $this->assertSame(SecurityGrade::F, $report->grade);
        $this->assertFalse($report->grade->meetsMinimum(SecurityGrade::C));
    }
}
