<?php

declare(strict_types=1);

namespace SiteProbe\Tls;

use SiteProbe\Exceptions\TransportException;

/**
 * Deterministic offline TLS inspector for unit testing and CI demos.
 */
final class FakeTlsInspector implements TlsInspectorInterface
{
    /** @var array<string, CertificateInfo> */
    private array $certificates = [];

    /**
     * @param array<string, CertificateInfo> $certificates Keyed by "host" or "host:port"
     */
    public function __construct(array $certificates = [])
    {
        foreach ($certificates as $key => $cert) {
            $this->register($key, $cert);
        }
    }

    public function register(string $hostOrHostPort, CertificateInfo $certificate): self
    {
        $this->certificates[strtolower(trim($hostOrHostPort))] = $certificate;
        return $this;
    }

    public function inspect(
        string $host,
        int $port = 443,
        float $timeoutSeconds = 10.0,
        int $warningThresholdDays = 30,
    ): CertificateInfo {
        $lowerHost = strtolower($host);
        $keyWithPort = sprintf('%s:%d', $lowerHost, $port);

        $cert = $this->certificates[$keyWithPort] ?? $this->certificates[$lowerHost] ?? null;
        if ($cert === null) {
            throw new TransportException(sprintf('No fake TLS certificate registered for %s:%d.', $host, $port));
        }

        return $cert->withWarningThreshold($warningThresholdDays);
    }
}
