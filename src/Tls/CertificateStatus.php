<?php

declare(strict_types=1);

namespace SiteProbe\Tls;

enum CertificateStatus: string
{
    case Valid = 'valid';
    case ExpiringSoon = 'expiring_soon';
    case Expired = 'expired';
    case NotYetValid = 'not_yet_valid';
    case SelfSigned = 'self_signed';
    case HostnameMismatch = 'hostname_mismatch';
    case Unavailable = 'unavailable';

    public function isPassing(): bool
    {
        return $this === self::Valid || $this === self::ExpiringSoon;
    }
}
