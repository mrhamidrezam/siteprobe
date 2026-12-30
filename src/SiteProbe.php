<?php

declare(strict_types=1);

namespace SiteProbe;

use DateTimeImmutable;
use SiteProbe\Audit\AssertionResult;
use SiteProbe\Audit\AuditOptions;
use SiteProbe\Audit\BudgetPolicy;
use SiteProbe\Audit\SiteAuditReport;
use SiteProbe\Crawl\RobotsParser;
use SiteProbe\Crawl\RobotsPolicy;
use SiteProbe\Crawl\SitemapParser;
use SiteProbe\Crawl\SitemapReport;
use SiteProbe\Exceptions\TransportException;
use SiteProbe\Http\HttpResponse;
use SiteProbe\Http\HttpTransportInterface;
use SiteProbe\Http\NativeHttpTransport;
use SiteProbe\Http\RedirectChain;
use SiteProbe\Http\RedirectHop;
use SiteProbe\Http\UrlNormalizer;
use SiteProbe\Security\SecurityHeaderAuditor;
use SiteProbe\Security\SecurityReport;
use SiteProbe\Seo\HtmlSeoAnalyzer;
use SiteProbe\Seo\SeoReport;
use SiteProbe\Tls\CertificateInfo;
use SiteProbe\Tls\NativeTlsInspector;
use SiteProbe\Tls\TlsInspectorInterface;

/**
 * High-level SiteProbe facade orchestrating uptime, redirects, TLS, security headers, SEO, and crawlability audits.
 */
final class SiteProbe
{
    public const string VERSION = '0.1.0';

    private readonly HttpTransportInterface $http;
    private readonly TlsInspectorInterface $tls;
    private readonly SecurityHeaderAuditor $securityAuditor;
    private readonly HtmlSeoAnalyzer $seoAnalyzer;
    private readonly RobotsParser $robotsParser;
    private readonly SitemapParser $sitemapParser;

    public function __construct(
        ?HttpTransportInterface $http = null,
        ?TlsInspectorInterface $tls = null,
        ?SecurityHeaderAuditor $securityAuditor = null,
        ?HtmlSeoAnalyzer $seoAnalyzer = null,
        ?RobotsParser $robotsParser = null,
        ?SitemapParser $sitemapParser = null,
    ) {
        $this->http = $http ?? new NativeHttpTransport();
        $this->tls = $tls ?? new NativeTlsInspector();
        $this->securityAuditor = $securityAuditor ?? new SecurityHeaderAuditor();
        $this->seoAnalyzer = $seoAnalyzer ?? new HtmlSeoAnalyzer();
        $this->robotsParser = $robotsParser ?? new RobotsParser();
        $this->sitemapParser = $sitemapParser ?? new SitemapParser();
    }

    /**
     * Execute a full end-to-end site audit on the target URL.
     */
    public function audit(string $url, ?AuditOptions $options = null): SiteAuditReport
    {
        $opts = $options ?? new AuditOptions();
        $normalizedTarget = UrlNormalizer::normalize($url);

        $chain = $this->traceRedirects($normalizedTarget, $opts);
        $finalResponse = $chain->finalResponse;
        $finalUrl = $chain->finalUrl;

        // Security headers audit
        $security = $this->securityAuditor->audit($finalResponse);

        // SSL/TLS certificate inspection
        $tlsInfo = null;
        $tlsError = null;
        if ($opts->checkTls && UrlNormalizer::extractScheme($finalUrl) === 'https') {
            try {
                $tlsInfo = $this->tls->inspect(
                    host: UrlNormalizer::extractHost($finalUrl),
                    port: UrlNormalizer::extractPort($finalUrl),
                    timeoutSeconds: $opts->timeoutSeconds,
                    warningThresholdDays: $opts->tlsWarningDays,
                );
            } catch (TransportException $e) {
                $tlsError = $e->getMessage();
            }
        }

        // HTML5 SEO & social metadata analysis
        $seo = null;
        if ($opts->checkSeo && $finalResponse->isHtml && trim($finalResponse->body) !== '') {
            $seo = $this->seoAnalyzer->analyze(
                html: $finalResponse->body,
                baseUrl: $finalUrl,
                xRobotsTagHeaders: $finalResponse->headerValues('x-robots-tag'),
            );
        }

        // Crawlability (robots.txt on final origin)
        $robots = null;
        $robotsStatus = null;
        $isAllowed = null;
        if ($opts->checkRobots) {
            $robotsUrl = UrlNormalizer::extractOrigin($finalUrl) . '/robots.txt';
            try {
                $robotsResp = $this->http->send(
                    method: 'GET',
                    url: $robotsUrl,
                    headers: array_merge(['User-Agent' => $opts->userAgent], $opts->headers),
                    timeoutSeconds: $opts->timeoutSeconds,
                );
                $robotsStatus = $robotsResp->statusCode;
                if ($robotsResp->isSuccess) {
                    $robots = $this->robotsParser->parse($robotsResp->body);
                    $isAllowed = $robots->isAllowed($finalUrl, $opts->userAgent);
                }
            } catch (TransportException) {
                // Gracefully degrade if robots.txt endpoint is unreachable
            }
        }

        return new SiteAuditReport(
            targetUrl: $normalizedTarget,
            redirectChain: $chain,
            security: $security,
            tls: $tlsInfo,
            tlsError: $tlsError,
            seo: $seo,
            robots: $robots,
            robotsStatusCode: $robotsStatus,
            isUrlAllowedByRobots: $isAllowed,
            auditedAt: new DateTimeImmutable('now'),
        );
    }

    /**
     * Trace HTTP redirects manually with loop and hop-limit detection.
     */
    public function traceRedirects(string $url, ?AuditOptions $options = null): RedirectChain
    {
        $opts = $options ?? new AuditOptions();
        $initialUrl = UrlNormalizer::normalize($url);
        $currentUrl = $initialUrl;

        $hops = [];
        $visited = [];
        $loopDetected = false;
        $maxExceeded = false;
        $headers = array_merge(['User-Agent' => $opts->userAgent], $opts->headers);

        $lastResponse = null;

        for ($step = 0; $step <= $opts->maxRedirects; $step++) {
            $visited[$currentUrl] = true;

            $response = $this->http->send('GET', $currentUrl, $headers, $opts->timeoutSeconds);
            $lastResponse = $response;

            $location = $response->isRedirect ? $response->header('location') : null;
            $hops[] = new RedirectHop(
                url: $currentUrl,
                statusCode: $response->statusCode,
                location: $location,
                latencyMs: $response->latencyMs,
            );

            if (!$response->isRedirect || $location === null || trim($location) === '') {
                break;
            }

            $nextUrl = UrlNormalizer::resolve($currentUrl, $location);
            if (isset($visited[$nextUrl])) {
                $loopDetected = true;
                break;
            }

            if ($step === $opts->maxRedirects) {
                $maxExceeded = true;
                break;
            }

            $currentUrl = $nextUrl;
        }

        assert($lastResponse instanceof HttpResponse);

        return new RedirectChain(
            initialUrl: $initialUrl,
            finalUrl: $currentUrl,
            hops: $hops,
            finalResponse: $lastResponse,
            loopDetected: $loopDetected,
            maxRedirectsExceeded: $maxExceeded,
        );
    }

    public function inspectTls(
        string $hostOrUrl,
        ?int $port = null,
        float $timeoutSeconds = 10.0,
        int $warningThresholdDays = 30,
    ): CertificateInfo {
        $host = str_contains($hostOrUrl, '://') || str_contains($hostOrUrl, '/')
            ? UrlNormalizer::extractHost($hostOrUrl)
            : strtolower(trim($hostOrUrl));
        $resolvedPort = $port ?? (str_contains($hostOrUrl, '://') ? UrlNormalizer::extractPort($hostOrUrl) : 443);

        return $this->tls->inspect($host, $resolvedPort, $timeoutSeconds, $warningThresholdDays);
    }

    /**
     * @param HttpResponse|array<string, string|list<string>> $source
     */
    public function auditHeaders(HttpResponse|array $source, bool $isHttps = true): SecurityReport
    {
        return $this->securityAuditor->audit($source, $isHttps);
    }

    /**
     * @param list<string> $xRobotsTagHeaders
     */
    public function analyzeHtml(string $html, ?string $baseUrl = null, array $xRobotsTagHeaders = []): SeoReport
    {
        return $this->seoAnalyzer->analyze($html, $baseUrl, $xRobotsTagHeaders);
    }

    public function parseRobots(string $content): RobotsPolicy
    {
        return $this->robotsParser->parse($content);
    }

    public function parseSitemap(string $xml): SitemapReport
    {
        return $this->sitemapParser->parse($xml);
    }

    public function evaluateBudget(SiteAuditReport $report, BudgetPolicy $budget): AssertionResult
    {
        return $budget->evaluate($report);
    }
}
