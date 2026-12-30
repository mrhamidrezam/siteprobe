<?php

declare(strict_types=1);

namespace SiteProbe\Audit;

use DateTimeImmutable;
use SiteProbe\Crawl\RobotsPolicy;
use SiteProbe\Http\HttpResponse;
use SiteProbe\Http\RedirectChain;
use SiteProbe\Http\UrlNormalizer;
use SiteProbe\Security\SecurityGrade;
use SiteProbe\Security\SecurityReport;
use SiteProbe\Seo\SeoReport;
use SiteProbe\Tls\CertificateInfo;
use SiteProbe\Tls\CertificateStatus;

/**
 * Unified website health, uptime, TLS, security headers, crawlability & HTML5 SEO audit report.
 */
final class SiteAuditReport
{
    public HttpResponse $response {
        get => $this->redirectChain->finalResponse;
    }

    public int $statusCode {
        get => $this->redirectChain->finalResponse->statusCode;
    }

    public string $finalUrl {
        get => $this->redirectChain->finalUrl;
    }

    public float $totalLatencyMs {
        get => $this->redirectChain->totalLatencyMs;
    }

    public bool $isHttps {
        get => UrlNormalizer::extractScheme($this->finalUrl) === 'https';
    }

    public bool $isUp {
        get => $this->statusCode >= 200 && $this->statusCode < 400
            && !$this->redirectChain->loopDetected
            && !$this->redirectChain->maxRedirectsExceeded;
    }

    public int $overallScore {
        get {
            $weights = [];
            // Availability & redirects (25%)
            $uptimeScore = $this->isUp ? 100 : ($this->statusCode >= 400 && $this->statusCode < 500 ? 40 : 0);
            if ($this->redirectChain->redirectCount > 3) {
                $uptimeScore = max(0, $uptimeScore - 15);
            }
            if ($this->redirectChain->httpsDowngraded) {
                $uptimeScore = max(0, $uptimeScore - 35);
            }
            $weights[] = ['score' => $uptimeScore, 'weight' => 0.25];

            // Security headers (30%)
            $weights[] = ['score' => $this->security->score, 'weight' => 0.30];

            // TLS certificate (20% when checked or non-HTTPS)
            if ($this->tls !== null) {
                $tlsScore = match ($this->tls->status) {
                    CertificateStatus::Valid => 100,
                    CertificateStatus::ExpiringSoon => 70,
                    CertificateStatus::SelfSigned => 35,
                    CertificateStatus::HostnameMismatch => 15,
                    CertificateStatus::Expired, CertificateStatus::NotYetValid => 0,
                    CertificateStatus::Unavailable => 0,
                };
                $weights[] = ['score' => $tlsScore, 'weight' => 0.20];
            } elseif (!$this->isHttps) {
                $weights[] = ['score' => 0, 'weight' => 0.20];
            }

            // SEO & HTML5 metadata (25% when available)
            if ($this->seo !== null) {
                $weights[] = ['score' => $this->seo->score, 'weight' => 0.25];
            }

            $totalWeight = 0.0;
            $weightedSum = 0.0;
            foreach ($weights as $entry) {
                $totalWeight += $entry['weight'];
                $weightedSum += $entry['score'] * $entry['weight'];
            }

            if ($totalWeight <= 0.0) {
                return 0;
            }

            return (int) round($weightedSum / $totalWeight);
        }
    }

    public SecurityGrade $overallGrade {
        get => SecurityGrade::fromScore($this->overallScore);
    }

    public function __construct(
        public private(set) string $targetUrl,
        public private(set) RedirectChain $redirectChain,
        public private(set) SecurityReport $security,
        public private(set) ?CertificateInfo $tls = null,
        public private(set) ?string $tlsError = null,
        public private(set) ?SeoReport $seo = null,
        public private(set) ?RobotsPolicy $robots = null,
        public private(set) ?int $robotsStatusCode = null,
        public private(set) ?bool $isUrlAllowedByRobots = null,
        public private(set) DateTimeImmutable $auditedAt = new DateTimeImmutable('now'),
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'targetUrl' => $this->targetUrl,
            'finalUrl' => $this->finalUrl,
            'auditedAt' => $this->auditedAt->format(DATE_ATOM),
            'isUp' => $this->isUp,
            'isHttps' => $this->isHttps,
            'statusCode' => $this->statusCode,
            'totalLatencyMs' => round($this->totalLatencyMs, 2),
            'overallScore' => $this->overallScore,
            'overallGrade' => $this->overallGrade->value,
            'redirectChain' => $this->redirectChain->toArray(),
            'tls' => $this->tls?->toArray(),
            'tlsError' => $this->tlsError,
            'security' => $this->security->toArray(),
            'seo' => $this->seo?->toArray(),
            'robots' => [
                'statusCode' => $this->robotsStatusCode,
                'isTargetAllowed' => $this->isUrlAllowedByRobots,
                'sitemaps' => $this->robots?->sitemaps ?? [],
                'policy' => $this->robots?->toArray(),
            ],
        ];
    }
}
