<?php

declare(strict_types=1);

namespace SiteProbe\Http;

/**
 * Full traced HTTP redirect chain with loop & scheme-transition diagnostics.
 */
final class RedirectChain
{
    public int $redirectCount {
        get => max(0, count($this->hops) - 1);
    }

    public float $totalLatencyMs {
        get {
            $sum = 0.0;
            foreach ($this->hops as $hop) {
                $sum += $hop->latencyMs;
            }
            return $sum;
        }
    }

    public bool $httpsUpgraded {
        get => UrlNormalizer::extractScheme($this->initialUrl) === 'http'
            && UrlNormalizer::extractScheme($this->finalUrl) === 'https';
    }

    public bool $httpsDowngraded {
        get {
            $sawHttps = false;
            foreach ($this->hops as $hop) {
                $scheme = UrlNormalizer::extractScheme($hop->url);
                if ($scheme === 'https') {
                    $sawHttps = true;
                } elseif ($sawHttps && $scheme === 'http') {
                    return true;
                }
            }
            return false;
        }
    }

    /**
     * @param list<RedirectHop> $hops
     */
    public function __construct(
        public private(set) string $initialUrl,
        public private(set) string $finalUrl,
        public private(set) array $hops,
        public private(set) HttpResponse $finalResponse,
        public private(set) bool $loopDetected = false,
        public private(set) bool $maxRedirectsExceeded = false,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'initialUrl' => $this->initialUrl,
            'finalUrl' => $this->finalUrl,
            'redirectCount' => $this->redirectCount,
            'totalLatencyMs' => round($this->totalLatencyMs, 2),
            'httpsUpgraded' => $this->httpsUpgraded,
            'httpsDowngraded' => $this->httpsDowngraded,
            'loopDetected' => $this->loopDetected,
            'maxRedirectsExceeded' => $this->maxRedirectsExceeded,
            'hops' => array_map(static fn (RedirectHop $hop): array => $hop->toArray(), $this->hops),
        ];
    }
}
