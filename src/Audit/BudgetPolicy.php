<?php

declare(strict_types=1);

namespace SiteProbe\Audit;

use SiteProbe\Security\SecurityGrade;

/**
 * Configurable SLA, security & SEO quality gate for CI/CD pipelines and synthetic monitoring.
 */
final readonly class BudgetPolicy
{
    /**
     * @param list<int> $allowedStatusCodes
     */
    public function __construct(
        public array $allowedStatusCodes = [200],
        public ?float $maxLatencyMs = null,
        public ?int $maxRedirects = null,
        public bool $requireHttps = false,
        public ?int $minTlsDaysRemaining = null,
        public ?SecurityGrade $minSecurityGrade = null,
        public ?int $minSeoScore = null,
        public bool $requireCanonical = false,
        public bool $requireSingleH1 = false,
        public bool $requireOpenGraph = false,
        public bool $requireIndexable = false,
        public bool $requireRobotsAllowed = false,
    ) {
    }

    public function evaluate(SiteAuditReport $report): AssertionResult
    {
        $rules = [];

        // 1. HTTP Status Code
        $statusOk = in_array($report->statusCode, $this->allowedStatusCodes, true);
        $rules[] = new AssertionRule(
            name: 'http.status_code',
            passed: $statusOk,
            expected: implode(' or ', array_map('strval', $this->allowedStatusCodes)),
            actual: (string) $report->statusCode,
            message: $statusOk ? null : sprintf('Expected HTTP status %s, got %d.', implode('/', $this->allowedStatusCodes), $report->statusCode),
        );

        // 2. Redirect loop / overflow
        $redirectHealthOk = !$report->redirectChain->loopDetected && !$report->redirectChain->maxRedirectsExceeded;
        $rules[] = new AssertionRule(
            name: 'http.redirect_health',
            passed: $redirectHealthOk,
            expected: 'no redirect loops or overflow',
            actual: $report->redirectChain->loopDetected
                ? 'loop_detected'
                : ($report->redirectChain->maxRedirectsExceeded ? 'max_redirects_exceeded' : 'clean'),
            message: $redirectHealthOk ? null : 'Redirect chain failed due to loop or excessive hops.',
        );

        // 3. Max Redirects
        if ($this->maxRedirects !== null) {
            $ok = $report->redirectChain->redirectCount <= $this->maxRedirects;
            $rules[] = new AssertionRule(
                name: 'http.max_redirects',
                passed: $ok,
                expected: sprintf('<= %d', $this->maxRedirects),
                actual: (string) $report->redirectChain->redirectCount,
                message: $ok ? null : sprintf('Redirect count %d exceeded budget of %d.', $report->redirectChain->redirectCount, $this->maxRedirects),
            );
        }

        // 4. Latency Budget
        if ($this->maxLatencyMs !== null) {
            $ok = $report->totalLatencyMs <= $this->maxLatencyMs;
            $rules[] = new AssertionRule(
                name: 'performance.latency_ms',
                passed: $ok,
                expected: sprintf('<= %.1f ms', $this->maxLatencyMs),
                actual: sprintf('%.1f ms', $report->totalLatencyMs),
                message: $ok ? null : sprintf('Total latency %.1f ms exceeded budget %.1f ms.', $report->totalLatencyMs, $this->maxLatencyMs),
            );
        }

        // 5. Require HTTPS
        if ($this->requireHttps) {
            $ok = $report->isHttps && !$report->redirectChain->httpsDowngraded;
            $rules[] = new AssertionRule(
                name: 'transport.https',
                passed: $ok,
                expected: 'https without downgrade',
                actual: $report->isHttps
                    ? ($report->redirectChain->httpsDowngraded ? 'https (with downgrade hop)' : 'https')
                    : 'http',
                message: $ok ? null : 'Final URL must be served over HTTPS without any downgrade hop.',
            );
        }

        // 6. TLS Certificate Days Remaining
        if ($this->minTlsDaysRemaining !== null) {
            $cert = $report->tls;
            $ok = $cert !== null
                && $cert->matchesHost
                && !$cert->isSelfSigned
                && !$cert->isExpired
                && $cert->daysRemaining >= $this->minTlsDaysRemaining;
            $actual = $cert === null
                ? ($report->tlsError ?? 'unavailable')
                : sprintf('%d days (%s)', $cert->daysRemaining, $cert->status->value);
            $rules[] = new AssertionRule(
                name: 'tls.certificate_validity',
                passed: $ok,
                expected: sprintf('valid cert >= %d days', $this->minTlsDaysRemaining),
                actual: $actual,
                message: $ok ? null : sprintf('TLS certificate failed minimum %d-day validity requirement (%s).', $this->minTlsDaysRemaining, $actual),
            );
        }

        // 7. Minimum Security Grade
        if ($this->minSecurityGrade !== null) {
            $ok = $report->security->grade->meetsMinimum($this->minSecurityGrade);
            $rules[] = new AssertionRule(
                name: 'security.headers_grade',
                passed: $ok,
                expected: sprintf('>= %s', $this->minSecurityGrade->value),
                actual: sprintf('%s (%d/100)', $report->security->grade->value, $report->security->score),
                message: $ok ? null : sprintf('Security grade %s is below required %s.', $report->security->grade->value, $this->minSecurityGrade->value),
            );
        }

        // 8. Minimum SEO Score
        if ($this->minSeoScore !== null) {
            $seo = $report->seo;
            $ok = $seo !== null && $seo->score >= $this->minSeoScore;
            $rules[] = new AssertionRule(
                name: 'seo.score',
                passed: $ok,
                expected: sprintf('>= %d/100', $this->minSeoScore),
                actual: $seo !== null ? sprintf('%d/100', $seo->score) : 'no HTML analyzed',
                message: $ok ? null : sprintf('SEO score %s is below budget %d.', $seo !== null ? (string) $seo->score : 'N/A', $this->minSeoScore),
            );
        }

        // 9. Canonical URL
        if ($this->requireCanonical) {
            $ok = $report->seo?->canonicalUrl !== null;
            $rules[] = new AssertionRule(
                name: 'seo.canonical',
                passed: $ok,
                expected: 'canonical link present',
                actual: $report->seo?->canonicalUrl ?? 'missing',
                message: $ok ? null : 'Missing <link rel="canonical"> element.',
            );
        }

        // 10. Single H1
        if ($this->requireSingleH1) {
            $h1Count = $report->seo?->h1Count ?? 0;
            $ok = $report->seo !== null && $h1Count === 1;
            $rules[] = new AssertionRule(
                name: 'seo.single_h1',
                passed: $ok,
                expected: 'exactly 1 <h1>',
                actual: sprintf('%d <h1>', $h1Count),
                message: $ok ? null : sprintf('Expected exactly 1 <h1> heading, found %d.', $h1Count),
            );
        }

        // 11. Complete OpenGraph
        if ($this->requireOpenGraph) {
            $ok = $report->seo?->hasCompleteOpenGraph === true;
            $rules[] = new AssertionRule(
                name: 'seo.opengraph',
                passed: $ok,
                expected: 'og:title, og:description, og:image',
                actual: $ok ? 'complete' : 'incomplete',
                message: $ok ? null : 'Incomplete OpenGraph metadata (requires og:title, og:description, og:image).',
            );
        }

        // 12. Indexable
        if ($this->requireIndexable) {
            $ok = $report->seo?->isIndexable === true;
            $rules[] = new AssertionRule(
                name: 'seo.indexable',
                passed: $ok,
                expected: 'indexable (no noindex)',
                actual: $ok ? 'indexable' : 'noindex or unavailable',
                message: $ok ? null : 'Page is marked noindex or HTML SEO report is unavailable.',
            );
        }

        // 13. Allowed by robots.txt
        if ($this->requireRobotsAllowed) {
            $ok = $report->isUrlAllowedByRobots !== false;
            $rules[] = new AssertionRule(
                name: 'crawl.robots_allowed',
                passed: $ok,
                expected: 'allowed by robots.txt',
                actual: $report->isUrlAllowedByRobots === false ? 'disallowed' : 'allowed',
                message: $ok ? null : 'Final URL is disallowed by robots.txt.',
            );
        }

        return new AssertionResult(targetUrl: $report->finalUrl, rules: $rules);
    }
}
