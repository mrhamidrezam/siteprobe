<?php

declare(strict_types=1);

namespace SiteProbe\Audit;

final readonly class AuditOptions
{
    /**
     * @param array<string, string> $headers
     */
    public function __construct(
        public float $timeoutSeconds = 10.0,
        public int $maxRedirects = 10,
        public int $tlsWarningDays = 30,
        public string $userAgent = 'SiteProbe/0.1 (+https://github.com/mrhamidrezam/siteprobe)',
        public bool $checkTls = true,
        public bool $checkSeo = true,
        public bool $checkRobots = true,
        public array $headers = [],
    ) {
    }
}
