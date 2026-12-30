<?php

declare(strict_types=1);

namespace SiteProbe\Tls;

use DateTimeImmutable;
use SiteProbe\Exceptions\TransportException;

/**
 * Native OpenSSL X.509 certificate and TLS handshake inspector.
 */
final readonly class NativeTlsInspector implements TlsInspectorInterface
{
    public function inspect(
        string $host,
        int $port = 443,
        float $timeoutSeconds = 10.0,
        int $warningThresholdDays = 30,
    ): CertificateInfo {
        if (!function_exists('openssl_x509_parse')) {
            throw new TransportException('The PHP OpenSSL extension is required for live TLS certificate inspection.');
        }

        $context = stream_context_create([
            'ssl' => [
                'capture_peer_cert' => true,
                'verify_peer' => false,
                'verify_peer_name' => false,
                'SNI_enabled' => true,
                'peer_name' => $host,
            ],
        ]);

        $errno = 0;
        $errstr = '';
        $socket = @stream_socket_client(
            sprintf('ssl://%s:%d', $host, $port),
            $errno,
            $errstr,
            $timeoutSeconds,
            STREAM_CLIENT_CONNECT,
            $context,
        );

        if ($socket === false) {
            throw new TransportException(sprintf(
                'TLS handshake failed for %s:%d (%d: %s).',
                $host,
                $port,
                $errno,
                $errstr !== '' ? $errstr : 'connection error'
            ));
        }

        try {
            $params = stream_context_get_params($socket);
            $meta = stream_get_meta_data($socket);
        } finally {
            fclose($socket);
        }

        $peerCert = $params['options']['ssl']['peer_certificate'] ?? null;
        if ($peerCert === null) {
            throw new TransportException(sprintf('No peer TLS certificate captured from %s:%d.', $host, $port));
        }

        $parsed = openssl_x509_parse($peerCert);
        if (!is_array($parsed)) {
            throw new TransportException(sprintf('Failed to parse X.509 certificate from %s:%d.', $host, $port));
        }

        $crypto = is_array($meta['crypto'] ?? null) ? $meta['crypto'] : [];
        $tlsProtocol = isset($crypto['protocol']) ? (string) $crypto['protocol'] : null;
        $cipherName = isset($crypto['cipher_name']) ? (string) $crypto['cipher_name'] : null;

        return self::fromParsedX509(
            host: $host,
            port: $port,
            parsed: $parsed,
            tlsProtocol: $tlsProtocol,
            cipherName: $cipherName,
            warningThresholdDays: $warningThresholdDays,
        );
    }

    /**
     * Construct a CertificateInfo from an openssl_x509_parse() array (testable offline).
     *
     * @param array<string, mixed> $parsed
     */
    public static function fromParsedX509(
        string $host,
        int $port,
        array $parsed,
        ?string $tlsProtocol = null,
        ?string $cipherName = null,
        int $warningThresholdDays = 30,
        ?DateTimeImmutable $referenceTime = null,
    ): CertificateInfo {
        $subject = is_array($parsed['subject'] ?? null) ? $parsed['subject'] : [];
        $issuer = is_array($parsed['issuer'] ?? null) ? $parsed['issuer'] : [];

        $subjectCn = self::stringifyField($subject['CN'] ?? '');
        $issuerCn = self::stringifyField($issuer['CN'] ?? '');
        $issuerOrg = self::stringifyField($issuer['O'] ?? $issuerCn);

        $sanRaw = (string) ($parsed['extensions']['subjectAltName'] ?? '');
        $sanDomains = self::parseSubjectAltNames($sanRaw);

        $validFromTs = (int) ($parsed['validFrom_time_t'] ?? 0);
        $validToTs = (int) ($parsed['validTo_time_t'] ?? 0);

        $validFrom = (new DateTimeImmutable())->setTimestamp($validFromTs);
        $validTo = (new DateTimeImmutable())->setTimestamp($validToTs);

        $isSelfSigned = $subject !== [] && $subject === $issuer;

        return new CertificateInfo(
            host: $host,
            port: $port,
            subjectCn: $subjectCn,
            issuerCn: $issuerCn,
            issuerOrg: $issuerOrg,
            sanDomains: $sanDomains,
            validFrom: $validFrom,
            validTo: $validTo,
            serialNumber: (string) ($parsed['serialNumberHex'] ?? $parsed['serialNumber'] ?? ''),
            signatureAlgorithm: (string) ($parsed['signatureTypeSN'] ?? $parsed['signatureTypeLN'] ?? ''),
            tlsProtocol: $tlsProtocol,
            cipherName: $cipherName,
            isSelfSigned: $isSelfSigned,
            warningThresholdDays: $warningThresholdDays,
            referenceTime: $referenceTime ?? new DateTimeImmutable('now'),
        );
    }

    /**
     * @return list<string>
     */
    public static function parseSubjectAltNames(string $raw): array
    {
        if (trim($raw) === '') {
            return [];
        }

        $domains = [];
        foreach (explode(',', $raw) as $entry) {
            $trimmed = trim($entry);
            if (stripos($trimmed, 'DNS:') === 0) {
                $val = trim(substr($trimmed, 4));
                if ($val !== '') {
                    $domains[] = $val;
                }
            } elseif (stripos($trimmed, 'IP Address:') === 0) {
                $val = trim(substr($trimmed, 11));
                if ($val !== '') {
                    $domains[] = $val;
                }
            }
        }

        return array_values(array_unique($domains));
    }

    private static function stringifyField(mixed $value): string
    {
        if (is_array($value)) {
            return (string) ($value[0] ?? '');
        }
        return (string) $value;
    }
}
