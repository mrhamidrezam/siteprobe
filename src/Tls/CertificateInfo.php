<?php

declare(strict_types=1);

namespace SiteProbe\Tls;

use DateTimeImmutable;

/**
 * X.509 SSL/TLS certificate snapshot with PHP 8.4 property hooks for live validity and RFC 6125 hostname matching.
 */
final class CertificateInfo
{
    public int $daysRemaining {
        get => (int) floor(($this->validTo->getTimestamp() - $this->referenceTime->getTimestamp()) / 86400);
    }

    public bool $isExpired {
        get => $this->referenceTime->getTimestamp() > $this->validTo->getTimestamp();
    }

    public bool $isNotYetValid {
        get => $this->referenceTime->getTimestamp() < $this->validFrom->getTimestamp();
    }

    public bool $matchesHost {
        get => self::matchHostname($this->host, $this->sanDomains !== [] ? $this->sanDomains : [$this->subjectCn]);
    }

    public CertificateStatus $status {
        get {
            if ($this->isNotYetValid) {
                return CertificateStatus::NotYetValid;
            }
            if ($this->isExpired) {
                return CertificateStatus::Expired;
            }
            if (!$this->matchesHost) {
                return CertificateStatus::HostnameMismatch;
            }
            if ($this->isSelfSigned) {
                return CertificateStatus::SelfSigned;
            }
            if ($this->daysRemaining <= $this->warningThresholdDays) {
                return CertificateStatus::ExpiringSoon;
            }
            return CertificateStatus::Valid;
        }
    }

    public bool $isHealthy {
        get => $this->status === CertificateStatus::Valid;
    }

    /**
     * @param list<string> $sanDomains
     */
    public function __construct(
        public private(set) string $host,
        public private(set) int $port,
        public private(set) string $subjectCn,
        public private(set) string $issuerCn,
        public private(set) string $issuerOrg,
        public private(set) array $sanDomains,
        public private(set) DateTimeImmutable $validFrom,
        public private(set) DateTimeImmutable $validTo,
        public private(set) string $serialNumber = '',
        public private(set) string $signatureAlgorithm = '',
        public private(set) ?string $tlsProtocol = null,
        public private(set) ?string $cipherName = null,
        public private(set) bool $isSelfSigned = false,
        public private(set) int $warningThresholdDays = 30,
        public private(set) DateTimeImmutable $referenceTime = new DateTimeImmutable('now'),
    ) {
    }

    public function withWarningThreshold(int $days, ?DateTimeImmutable $referenceTime = null): self
    {
        return new self(
            host: $this->host,
            port: $this->port,
            subjectCn: $this->subjectCn,
            issuerCn: $this->issuerCn,
            issuerOrg: $this->issuerOrg,
            sanDomains: $this->sanDomains,
            validFrom: $this->validFrom,
            validTo: $this->validTo,
            serialNumber: $this->serialNumber,
            signatureAlgorithm: $this->signatureAlgorithm,
            tlsProtocol: $this->tlsProtocol,
            cipherName: $this->cipherName,
            isSelfSigned: $this->isSelfSigned,
            warningThresholdDays: $days,
            referenceTime: $referenceTime ?? $this->referenceTime,
        );
    }

    /**
     * RFC 6125 hostname matching (exact or single-label left-most wildcard *.example.com).
     *
     * @param list<string> $patterns
     */
    public static function matchHostname(string $host, array $patterns): bool
    {
        $target = strtolower(trim($host, ". \t\n\r"));
        if ($target === '') {
            return false;
        }

        return array_any($patterns, static function (string $rawPattern) use ($target): bool {
            $pattern = strtolower(trim($rawPattern, ". \t\n\r"));
            if ($pattern === '') {
                return false;
            }
            if ($pattern === $target) {
                return true;
            }
            if (str_starts_with($pattern, '*.')) {
                $suffix = substr($pattern, 2);
                if (!str_contains($suffix, '.') || !str_ends_with($target, '.' . $suffix)) {
                    return false;
                }
                $prefix = substr($target, 0, strlen($target) - strlen($suffix) - 1);
                return $prefix !== '' && !str_contains($prefix, '.');
            }
            return false;
        });
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'host' => $this->host,
            'port' => $this->port,
            'status' => $this->status->value,
            'subjectCn' => $this->subjectCn,
            'issuerCn' => $this->issuerCn,
            'issuerOrg' => $this->issuerOrg,
            'sanDomains' => $this->sanDomains,
            'validFrom' => $this->validFrom->format(DATE_ATOM),
            'validTo' => $this->validTo->format(DATE_ATOM),
            'daysRemaining' => $this->daysRemaining,
            'matchesHost' => $this->matchesHost,
            'isSelfSigned' => $this->isSelfSigned,
            'serialNumber' => $this->serialNumber,
            'signatureAlgorithm' => $this->signatureAlgorithm,
            'tlsProtocol' => $this->tlsProtocol,
            'cipherName' => $this->cipherName,
        ];
    }
}
