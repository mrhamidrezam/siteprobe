<?php

declare(strict_types=1);

namespace SiteProbe\Tests;

use DateTimeImmutable;
use SiteProbe\Tls\CertificateInfo;
use SiteProbe\Tls\CertificateStatus;
use SiteProbe\Tls\NativeTlsInspector;

final class TlsCertificateTest extends TestCase
{
    public function testRfc6125WildcardHostnameMatching(): void
    {
        $patterns = ['example.com', '*.example.com'];

        $this->assertTrue(CertificateInfo::matchHostname('example.com', $patterns));
        $this->assertTrue(CertificateInfo::matchHostname('API.Example.COM', $patterns));
        $this->assertTrue(CertificateInfo::matchHostname('shop.example.com', $patterns));
        $this->assertFalse(CertificateInfo::matchHostname('deep.sub.example.com', $patterns));
        $this->assertFalse(CertificateInfo::matchHostname('evil-example.com', $patterns));
        $this->assertFalse(CertificateInfo::matchHostname('example.com', ['*.example.com']));
    }

    public function testFromParsedX509ValidAndExpiringSoon(): void
    {
        $now = new DateTimeImmutable('2026-12-30T10:00:00Z');
        $parsed = [
            'subject' => ['CN' => '*.acme.ir'],
            'issuer' => ['CN' => 'R11', 'O' => "Let's Encrypt"],
            'extensions' => [
                'subjectAltName' => 'DNS:acme.ir, DNS:*.acme.ir, IP Address:198.51.100.10',
            ],
            'validFrom_time_t' => $now->modify('-30 days')->getTimestamp(),
            'validTo_time_t' => $now->modify('+60 days')->getTimestamp(),
            'serialNumberHex' => '03ABCD1234',
            'signatureTypeSN' => 'RSA-SHA256',
        ];

        $cert = NativeTlsInspector::fromParsedX509(
            host: 'api.acme.ir',
            port: 443,
            parsed: $parsed,
            tlsProtocol: 'TLSv1.3',
            cipherName: 'TLS_AES_256_GCM_SHA384',
            warningThresholdDays: 30,
            referenceTime: $now,
        );

        $this->assertSame(CertificateStatus::Valid, $cert->status);
        $this->assertTrue($cert->isHealthy);
        $this->assertTrue($cert->matchesHost);
        $this->assertSame(60, $cert->daysRemaining);
        $this->assertSame(['acme.ir', '*.acme.ir', '198.51.100.10'], $cert->sanDomains);

        $strictWarn = $cert->withWarningThreshold(90, $now);
        $this->assertSame(CertificateStatus::ExpiringSoon, $strictWarn->status);
        $this->assertTrue($strictWarn->status->isPassing());
    }

    public function testExpiredSelfSignedAndMismatchStates(): void
    {
        $now = new DateTimeImmutable('2026-12-30T10:00:00Z');

        $expired = new CertificateInfo(
            host: 'expired.test',
            port: 443,
            subjectCn: 'expired.test',
            issuerCn: 'CA',
            issuerOrg: 'CA Org',
            sanDomains: ['expired.test'],
            validFrom: $now->modify('-100 days'),
            validTo: $now->modify('-2 days'),
            referenceTime: $now,
        );
        $this->assertSame(CertificateStatus::Expired, $expired->status);
        $this->assertFalse($expired->status->isPassing());

        $selfSigned = new CertificateInfo(
            host: 'dev.local',
            port: 443,
            subjectCn: 'dev.local',
            issuerCn: 'dev.local',
            issuerOrg: 'dev.local',
            sanDomains: ['dev.local'],
            validFrom: $now->modify('-1 day'),
            validTo: $now->modify('+90 days'),
            isSelfSigned: true,
            referenceTime: $now,
        );
        $this->assertSame(CertificateStatus::SelfSigned, $selfSigned->status);

        $mismatch = new CertificateInfo(
            host: 'wrong.test',
            port: 443,
            subjectCn: 'other.test',
            issuerCn: 'CA',
            issuerOrg: 'CA Org',
            sanDomains: ['other.test'],
            validFrom: $now->modify('-1 day'),
            validTo: $now->modify('+90 days'),
            referenceTime: $now,
        );
        $this->assertSame(CertificateStatus::HostnameMismatch, $mismatch->status);
        $this->assertFalse($mismatch->matchesHost);
    }
}
