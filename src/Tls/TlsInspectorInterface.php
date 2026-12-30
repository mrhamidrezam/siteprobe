<?php

declare(strict_types=1);

namespace SiteProbe\Tls;

interface TlsInspectorInterface
{
    public function inspect(
        string $host,
        int $port = 443,
        float $timeoutSeconds = 10.0,
        int $warningThresholdDays = 30,
    ): CertificateInfo;
}
