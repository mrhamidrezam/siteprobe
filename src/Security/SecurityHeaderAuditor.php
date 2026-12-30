<?php

declare(strict_types=1);

namespace SiteProbe\Security;

use SiteProbe\Http\HttpResponse;

/**
 * OWASP & Mozilla Observatory-inspired HTTP security headers auditor.
 */
final class SecurityHeaderAuditor
{
    private const array SAFE_REFERRER_POLICIES = [
        'no-referrer',
        'same-origin',
        'strict-origin',
        'strict-origin-when-cross-origin',
        'origin-when-cross-origin',
    ];

    /**
     * @param HttpResponse|array<string, string|list<string>> $source
     */
    public function audit(HttpResponse|array $source, bool $isHttps = true): SecurityReport
    {
        $headers = $source instanceof HttpResponse
            ? $source->headers
            : $this->normalizeHeaderMap($source);

        if ($source instanceof HttpResponse) {
            $isHttps = str_starts_with(strtolower($source->url), 'https://');
        }

        $score = 100;
        $findings = [];
        $leakyHeaders = [];
        $cspDirectives = [];
        $hstsDetails = null;

        // 1. Strict-Transport-Security (HSTS)
        $hsts = $this->firstHeader($headers, 'strict-transport-security');
        if (!$isHttps) {
            $score -= 25;
            $findings[] = new HeaderFinding(
                header: 'Strict-Transport-Security',
                status: 'fail',
                severity: 'critical',
                message: 'Response served over plain HTTP without TLS transport encryption.',
                recommendation: 'Redirect all HTTP traffic to HTTPS (301/308) and emit Strict-Transport-Security.',
                pointsDelta: -25,
            );
        } elseif ($hsts === null) {
            $score -= 20;
            $findings[] = new HeaderFinding(
                header: 'Strict-Transport-Security',
                status: 'fail',
                severity: 'high',
                message: 'Missing HSTS header on HTTPS response.',
                recommendation: 'Add "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload".',
                pointsDelta: -20,
            );
        } else {
            $hstsDetails = $this->parseHsts($hsts);
            if ($hstsDetails['maxAge'] < 15_768_000) {
                $score -= 8;
                $findings[] = new HeaderFinding(
                    header: 'Strict-Transport-Security',
                    status: 'warn',
                    severity: 'medium',
                    message: sprintf('HSTS max-age is %d seconds (recommended >= 31536000 / 1 year).', $hstsDetails['maxAge']),
                    value: $hsts,
                    recommendation: 'Increase max-age to at least 31536000 seconds.',
                    pointsDelta: -8,
                );
            } else {
                $findings[] = new HeaderFinding(
                    header: 'Strict-Transport-Security',
                    status: 'pass',
                    severity: 'info',
                    message: sprintf(
                        'Strong HSTS policy (max-age=%d%s%s).',
                        $hstsDetails['maxAge'],
                        $hstsDetails['includeSubDomains'] ? ', includeSubDomains' : '',
                        $hstsDetails['preload'] ? ', preload' : '',
                    ),
                    value: $hsts,
                );
            }
        }

        // 2. Content-Security-Policy (CSP)
        $csp = $this->firstHeader($headers, 'content-security-policy');
        if ($csp === null) {
            $score -= 20;
            $findings[] = new HeaderFinding(
                header: 'Content-Security-Policy',
                status: 'fail',
                severity: 'high',
                message: 'Missing Content-Security-Policy header.',
                recommendation: "Define a strict CSP starting with \"default-src 'self'; object-src 'none'; base-uri 'self'\".",
                pointsDelta: -20,
            );
        } else {
            $cspDirectives = $this->parseCsp($csp);
            $scriptSources = $cspDirectives['script-src'] ?? $cspDirectives['default-src'] ?? [];
            $hasUnsafeInline = array_any($scriptSources, static fn (string $t): bool => strtolower($t) === "'unsafe-inline'");
            $hasUnsafeEval = array_any($scriptSources, static fn (string $t): bool => strtolower($t) === "'unsafe-eval'");
            $hasWildcard = array_any($scriptSources, static fn (string $t): bool => $t === '*');

            if ($hasUnsafeInline || $hasUnsafeEval || $hasWildcard) {
                $weakTokens = array_values(array_filter([
                    $hasUnsafeInline ? "'unsafe-inline'" : null,
                    $hasUnsafeEval ? "'unsafe-eval'" : null,
                    $hasWildcard ? '*' : null,
                ]));
                $score -= 10;
                $findings[] = new HeaderFinding(
                    header: 'Content-Security-Policy',
                    status: 'warn',
                    severity: 'medium',
                    message: sprintf('CSP present but script execution allows weakened directives: %s.', implode(', ', $weakTokens)),
                    value: $csp,
                    recommendation: 'Replace unsafe script directives with cryptographic nonces or SHA-256 hashes.',
                    pointsDelta: -10,
                );
            } else {
                $findings[] = new HeaderFinding(
                    header: 'Content-Security-Policy',
                    status: 'pass',
                    severity: 'info',
                    message: sprintf('CSP enforced with %d directive(s) and no unsafe script wildcards.', count($cspDirectives)),
                    value: $csp,
                );
            }
        }

        // 3. X-Content-Type-Options
        $xcto = $this->firstHeader($headers, 'x-content-type-options');
        if ($xcto === null || strtolower(trim($xcto)) !== 'nosniff') {
            $score -= 10;
            $findings[] = new HeaderFinding(
                header: 'X-Content-Type-Options',
                status: 'fail',
                severity: 'medium',
                message: $xcto === null ? 'Missing X-Content-Type-Options header.' : sprintf('Unexpected X-Content-Type-Options value "%s".', $xcto),
                value: $xcto,
                recommendation: 'Set "X-Content-Type-Options: nosniff" to block MIME-type sniffing.',
                pointsDelta: -10,
            );
        } else {
            $findings[] = new HeaderFinding(
                header: 'X-Content-Type-Options',
                status: 'pass',
                severity: 'info',
                message: 'MIME sniffing disabled via nosniff.',
                value: $xcto,
            );
        }

        // 4. Clickjacking protection (CSP frame-ancestors OR X-Frame-Options)
        $xfo = $this->firstHeader($headers, 'x-frame-options');
        $hasFrameAncestors = isset($cspDirectives['frame-ancestors']);
        $validXfo = $xfo !== null && in_array(strtoupper(trim($xfo)), ['DENY', 'SAMEORIGIN'], true);

        if ($hasFrameAncestors || $validXfo) {
            $findings[] = new HeaderFinding(
                header: $hasFrameAncestors ? 'Content-Security-Policy (frame-ancestors)' : 'X-Frame-Options',
                status: 'pass',
                severity: 'info',
                message: $hasFrameAncestors
                    ? sprintf('Clickjacking mitigated via CSP frame-ancestors (%s).', implode(' ', $cspDirectives['frame-ancestors']))
                    : sprintf('Clickjacking mitigated via X-Frame-Options: %s.', strtoupper(trim((string) $xfo))),
                value: $hasFrameAncestors ? implode(' ', $cspDirectives['frame-ancestors']) : $xfo,
            );
        } else {
            $score -= 10;
            $findings[] = new HeaderFinding(
                header: 'X-Frame-Options',
                status: 'fail',
                severity: 'medium',
                message: 'Missing clickjacking defense (neither CSP frame-ancestors nor valid X-Frame-Options).',
                value: $xfo,
                recommendation: "Add CSP \"frame-ancestors 'none'\" (or 'self') and/or \"X-Frame-Options: DENY\".",
                pointsDelta: -10,
            );
        }

        // 5. Referrer-Policy
        $referrer = $this->firstHeader($headers, 'referrer-policy');
        if ($referrer === null) {
            $score -= 8;
            $findings[] = new HeaderFinding(
                header: 'Referrer-Policy',
                status: 'warn',
                severity: 'low',
                message: 'Missing Referrer-Policy header.',
                recommendation: 'Set "Referrer-Policy: strict-origin-when-cross-origin" or "no-referrer".',
                pointsDelta: -8,
            );
        } else {
            $tokens = array_map(static fn (string $v): string => strtolower(trim($v)), explode(',', $referrer));
            $effective = end($tokens) ?: '';
            if (in_array($effective, self::SAFE_REFERRER_POLICIES, true)) {
                $findings[] = new HeaderFinding(
                    header: 'Referrer-Policy',
                    status: 'pass',
                    severity: 'info',
                    message: sprintf('Privacy-preserving Referrer-Policy (%s).', $effective),
                    value: $referrer,
                );
            } else {
                $score -= 5;
                $findings[] = new HeaderFinding(
                    header: 'Referrer-Policy',
                    status: 'warn',
                    severity: 'low',
                    message: sprintf('Permissive Referrer-Policy "%s" may leak URL paths to third parties.', $referrer),
                    value: $referrer,
                    recommendation: 'Use "strict-origin-when-cross-origin" or "no-referrer".',
                    pointsDelta: -5,
                );
            }
        }

        // 6. Permissions-Policy
        $permissions = $this->firstHeader($headers, 'permissions-policy');
        if ($permissions === null) {
            $score -= 6;
            $findings[] = new HeaderFinding(
                header: 'Permissions-Policy',
                status: 'warn',
                severity: 'low',
                message: 'Missing Permissions-Policy header to restrict sensitive browser APIs.',
                recommendation: 'Set "Permissions-Policy: camera=(), microphone=(), geolocation=()".',
                pointsDelta: -6,
            );
        } else {
            $findings[] = new HeaderFinding(
                header: 'Permissions-Policy',
                status: 'pass',
                severity: 'info',
                message: 'Browser feature permissions explicitly restricted.',
                value: $permissions,
            );
        }

        // 7. Cross-Origin-Opener-Policy (COOP)
        $coop = $this->firstHeader($headers, 'cross-origin-opener-policy');
        if ($coop === null) {
            $score -= 5;
            $findings[] = new HeaderFinding(
                header: 'Cross-Origin-Opener-Policy',
                status: 'warn',
                severity: 'low',
                message: 'Missing Cross-Origin-Opener-Policy (COOP) header.',
                recommendation: 'Set "Cross-Origin-Opener-Policy: same-origin" for process isolation.',
                pointsDelta: -5,
            );
        } else {
            $findings[] = new HeaderFinding(
                header: 'Cross-Origin-Opener-Policy',
                status: 'pass',
                severity: 'info',
                message: sprintf('Cross-Origin-Opener-Policy configured (%s).', trim($coop)),
                value: $coop,
            );
        }

        // 8. Information Disclosure / Leaky Headers
        foreach (['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version'] as $leaky) {
            $val = $this->firstHeader($headers, $leaky);
            if ($val !== null) {
                $leakyHeaders[$leaky] = $val;
                $score -= 4;
                $findings[] = new HeaderFinding(
                    header: $leaky,
                    status: 'warn',
                    severity: 'low',
                    message: sprintf('Discloses backend stack details via %s: %s.', $leaky, $val),
                    value: $val,
                    recommendation: sprintf('Strip the "%s" header at the web server or reverse proxy.', $leaky),
                    pointsDelta: -4,
                );
            }
        }

        $server = $this->firstHeader($headers, 'server');
        if ($server !== null && preg_match('/\/\d+\.\d+/', $server) === 1) {
            $leakyHeaders['server'] = $server;
            $score -= 3;
            $findings[] = new HeaderFinding(
                header: 'Server',
                status: 'warn',
                severity: 'low',
                message: sprintf('Server header exposes exact software version: "%s".', $server),
                value: $server,
                recommendation: 'Disable ServerTokens / server_tokens to avoid broadcasting exact versions.',
                pointsDelta: -3,
            );
        }

        // 9. Set-Cookie hardening check
        $cookies = $headers['set-cookie'] ?? [];
        foreach ($cookies as $cookie) {
            $cookieName = trim(explode('=', $cookie, 2)[0]);
            $missingFlags = [];
            if ($isHttps && preg_match('/;\s*secure\b/i', $cookie) !== 1) {
                $missingFlags[] = 'Secure';
            }
            if (preg_match('/;\s*httponly\b/i', $cookie) !== 1) {
                $missingFlags[] = 'HttpOnly';
            }
            if (preg_match('/;\s*samesite\s*=/i', $cookie) !== 1) {
                $missingFlags[] = 'SameSite';
            }

            if ($missingFlags !== []) {
                $penalty = min(8, count($missingFlags) * 3);
                $score -= $penalty;
                $findings[] = new HeaderFinding(
                    header: sprintf('Set-Cookie (%s)', $cookieName !== '' ? $cookieName : 'unnamed'),
                    status: 'warn',
                    severity: 'medium',
                    message: sprintf('Cookie "%s" missing attributes: %s.', $cookieName, implode(', ', $missingFlags)),
                    recommendation: 'Add Secure; HttpOnly; SameSite=Lax (or Strict) to session/auth cookies.',
                    pointsDelta: -$penalty,
                );
            }
        }

        return new SecurityReport(
            score: max(0, min(100, $score)),
            findings: $findings,
            leakyHeaders: $leakyHeaders,
            cspDirectives: $cspDirectives,
            hstsDetails: $hstsDetails,
        );
    }

    /**
     * @return array{maxAge: int, includeSubDomains: bool, preload: bool}
     */
    private function parseHsts(string $value): array
    {
        $maxAge = 0;
        if (preg_match('/max-age\s*=\s*(\d+)/i', $value, $m) === 1) {
            $maxAge = (int) $m[1];
        }

        return [
            'maxAge' => $maxAge,
            'includeSubDomains' => preg_match('/\bincludeSubDomains\b/i', $value) === 1,
            'preload' => preg_match('/\bpreload\b/i', $value) === 1,
        ];
    }

    /**
     * @return array<string, list<string>>
     */
    private function parseCsp(string $csp): array
    {
        $directives = [];
        foreach (explode(';', $csp) as $part) {
            $trimmed = trim($part);
            if ($trimmed === '') {
                continue;
            }
            $tokens = preg_split('/\s+/', $trimmed) ?: [];
            if ($tokens === []) {
                continue;
            }
            $name = strtolower(array_shift($tokens));
            $directives[$name] = array_values($tokens);
        }
        return $directives;
    }

    /**
     * @param array<string, string|list<string>> $raw
     * @return array<string, list<string>>
     */
    private function normalizeHeaderMap(array $raw): array
    {
        $normalized = [];
        foreach ($raw as $k => $v) {
            $key = strtolower(trim((string) $k));
            if ($key === '') {
                continue;
            }
            $normalized[$key] = is_array($v) ? array_values(array_map('strval', $v)) : [(string) $v];
        }
        return $normalized;
    }

    /**
     * @param array<string, list<string>> $headers
     */
    private function firstHeader(array $headers, string $name): ?string
    {
        $values = $headers[$name] ?? null;
        if ($values === null || $values === []) {
            return null;
        }
        return trim($values[0]);
    }
}
