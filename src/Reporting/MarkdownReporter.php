<?php

declare(strict_types=1);

namespace SiteProbe\Reporting;

use SiteProbe\Audit\AssertionResult;
use SiteProbe\Audit\SiteAuditReport;

/**
 * Generates crisp GitHub-Flavored Markdown reports for PR checks, release gates, and ops digests.
 */
final class MarkdownReporter
{
    public function render(SiteAuditReport $report, ?AssertionResult $assertions = null): string
    {
        $lines = [];
        $lines[] = sprintf('# SiteProbe Audit Report — `%s`', $report->finalUrl);
        $lines[] = '';
        $lines[] = sprintf(
            '> **Overall Grade:** `%s` (%d/100) · **Status:** `%d` · **Latency:** `%.1f ms` · **Redirects:** `%d` · **Audited:** `%s`',
            $report->overallGrade->value,
            $report->overallScore,
            $report->statusCode,
            $report->totalLatencyMs,
            $report->redirectChain->redirectCount,
            $report->auditedAt->format('Y-m-d H:i:s T'),
        );
        $lines[] = '';

        // Redirect chain
        if ($report->redirectChain->redirectCount > 0) {
            $lines[] = '## Redirect Chain';
            $lines[] = '';
            $lines[] = '| # | Status | URL | Latency |';
            $lines[] = '|---|--------|-----|---------|';
            foreach ($report->redirectChain->hops as $idx => $hop) {
                $lines[] = sprintf('| %d | `%d` | `%s` | %.1f ms |', $idx + 1, $hop->statusCode, $hop->url, $hop->latencyMs);
            }
            $lines[] = '';
        }

        // TLS Certificate
        if ($report->tls !== null) {
            $cert = $report->tls;
            $lines[] = '## SSL/TLS Certificate';
            $lines[] = '';
            $lines[] = '| Field | Value |';
            $lines[] = '|-------|-------|';
            $lines[] = sprintf('| Status | `%s` |', $cert->status->value);
            $lines[] = sprintf('| Subject CN | `%s` |', $cert->subjectCn !== '' ? $cert->subjectCn : 'N/A');
            $lines[] = sprintf('| Issuer | `%s` |', $cert->issuerOrg !== '' ? $cert->issuerOrg : $cert->issuerCn);
            $lines[] = sprintf('| Days Remaining | `%d` (expires `%s`) |', $cert->daysRemaining, $cert->validTo->format('Y-m-d'));
            $lines[] = sprintf('| Protocol / Cipher | `%s` / `%s` |', $cert->tlsProtocol ?? 'N/A', $cert->cipherName ?? 'N/A');
            $lines[] = sprintf('| SANs (%d) | `%s` |', count($cert->sanDomains), implode(', ', array_slice($cert->sanDomains, 0, 8)));
            $lines[] = '';
        } elseif ($report->tlsError !== null) {
            $lines[] = '## SSL/TLS Certificate';
            $lines[] = '';
            $lines[] = sprintf('> **TLS Inspection Error:** %s', $report->tlsError);
            $lines[] = '';
        }

        // Security Headers
        $lines[] = sprintf('## HTTP Security Headers — Grade `%s` (%d/100)', $report->security->grade->value, $report->security->score);
        $lines[] = '';
        $lines[] = '| Status | Header | Detail |';
        $lines[] = '|--------|--------|--------|';
        foreach ($report->security->findings as $finding) {
            $icon = match ($finding->status) {
                'pass' => 'PASS',
                'warn' => 'WARN',
                'fail' => 'FAIL',
                default => 'INFO',
            };
            $lines[] = sprintf('| `%s` | `%s` | %s |', $icon, $finding->header, $finding->message);
        }
        $lines[] = '';

        // SEO
        if ($report->seo !== null) {
            $seo = $report->seo;
            $lines[] = sprintf('## HTML5 SEO & Metadata — %d/100', $seo->score);
            $lines[] = '';
            $lines[] = '| Metric | Value |';
            $lines[] = '|--------|-------|';
            $lines[] = sprintf('| Title | %s (`%d` chars) |', $seo->title ?? '_missing_', $seo->titleLength);
            $lines[] = sprintf('| Description | %s (`%d` chars) |', $seo->metaDescription ?? '_missing_', $seo->descriptionLength);
            $lines[] = sprintf('| Canonical | `%s` |', $seo->canonicalUrl ?? 'missing');
            $lines[] = sprintf('| Language / Dir | `%s` / `%s` |', $seo->lang ?? 'unset', $seo->dir ?? 'unset');
            $lines[] = sprintf('| Indexable | `%s` |', $seo->isIndexable ? 'yes' : 'no');
            $lines[] = sprintf('| Headings / H1 | `%d` total (`%d` H1) |', count($seo->headings), $seo->h1Count);
            $lines[] = sprintf('| Images | `%d` total (`%d` missing alt) |', $seo->imageCount, $seo->imagesMissingAlt);
            $lines[] = sprintf('| OpenGraph | `%s` (%d tags) |', $seo->hasCompleteOpenGraph ? 'complete' : 'incomplete', count($seo->openGraph));
            $lines[] = sprintf('| JSON-LD Blocks | `%d` |', count($seo->jsonLd));
            $lines[] = sprintf('| Body Word Count | `%d` |', $seo->wordCount);
            $lines[] = '';
        }

        // Assertions / Budget Gate
        if ($assertions !== null) {
            $lines[] = sprintf('## SLA & Quality Gate — %s (%d/%d passed)', $assertions->passed ? 'PASSED' : 'FAILED', $assertions->passedCount, count($assertions->rules));
            $lines[] = '';
            $lines[] = '| Result | Rule | Expected | Actual |';
            $lines[] = '|--------|------|----------|--------|';
            foreach ($assertions->rules as $rule) {
                $lines[] = sprintf(
                    '| `%s` | `%s` | %s | %s |',
                    $rule->passed ? 'PASS' : 'FAIL',
                    $rule->name,
                    $rule->expected,
                    $rule->actual,
                );
            }
            $lines[] = '';
        }

        return implode("\n", $lines);
    }
}
