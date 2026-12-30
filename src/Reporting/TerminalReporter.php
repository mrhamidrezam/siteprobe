<?php

declare(strict_types=1);

namespace SiteProbe\Reporting;

use SiteProbe\Audit\AssertionResult;
use SiteProbe\Audit\SiteAuditReport;

/**
 * Clean terminal summary renderer with optional ANSI styling.
 */
final class TerminalReporter
{
    public function render(SiteAuditReport $report, ?AssertionResult $assertions = null, bool $ansi = true): string
    {
        $bold = $ansi ? "\033[1m" : '';
        $dim = $ansi ? "\033[2m" : '';
        $green = $ansi ? "\033[32m" : '';
        $yellow = $ansi ? "\033[33m" : '';
        $red = $ansi ? "\033[31m" : '';
        $cyan = $ansi ? "\033[36m" : '';
        $reset = $ansi ? "\033[0m" : '';

        $gradeColor = match ($report->overallGrade->value) {
            'A+', 'A' => $green,
            'B', 'C' => $yellow,
            default => $red,
        };

        $lines = [];
        $lines[] = sprintf('%sSiteProbe Audit%s %s%s%s', $bold, $reset, $cyan, $report->finalUrl, $reset);
        $lines[] = str_repeat('-', 72);
        $lines[] = sprintf(
            'Overall: %s%s%s (%d/100) | HTTP: %d | Latency: %.1f ms | Redirects: %d',
            $gradeColor . $bold,
            $report->overallGrade->value,
            $reset,
            $report->overallScore,
            $report->statusCode,
            $report->totalLatencyMs,
            $report->redirectChain->redirectCount,
        );

        if ($report->tls !== null) {
            $cert = $report->tls;
            $tlsColor = $cert->isHealthy ? $green : ($cert->status->isPassing() ? $yellow : $red);
            $lines[] = sprintf(
                'TLS:     %s%s%s | Days left: %d | Issuer: %s | Protocol: %s',
                $tlsColor,
                strtoupper($cert->status->value),
                $reset,
                $cert->daysRemaining,
                $cert->issuerOrg !== '' ? $cert->issuerOrg : $cert->issuerCn,
                $cert->tlsProtocol ?? 'N/A',
            );
        } elseif ($report->tlsError !== null) {
            $lines[] = sprintf('TLS:     %sERROR%s | %s', $red, $reset, $report->tlsError);
        }

        $lines[] = sprintf(
            'Headers: Grade %s (%d/100) | Pass: %d, Warn: %d, Fail: %d',
            $report->security->grade->value,
            $report->security->score,
            $report->security->passedCount,
            $report->security->warningCount,
            $report->security->failedCount,
        );

        if ($report->seo !== null) {
            $seo = $report->seo;
            $lines[] = sprintf(
                'SEO:     %d/100 | Title: %d chars | H1: %d | Images w/o alt: %d/%d | Words: %d',
                $seo->score,
                $seo->titleLength,
                $seo->h1Count,
                $seo->imagesMissingAlt,
                $seo->imageCount,
                $seo->wordCount,
            );
        }

        if ($report->robots !== null) {
            $lines[] = sprintf(
                'Robots:  HTTP %d | Target allowed: %s | Sitemaps: %d',
                $report->robotsStatusCode ?? 0,
                $report->isUrlAllowedByRobots === false ? 'NO' : 'YES',
                count($report->robots->sitemaps),
            );
        }

        if ($assertions !== null) {
            $lines[] = '';
            $badge = $assertions->passed ? "{$green}PASSED{$reset}" : "{$red}FAILED{$reset}";
            $lines[] = sprintf('%sSLA Gate:%s %s (%d/%d rules passed)', $bold, $reset, $badge, $assertions->passedCount, count($assertions->rules));
            foreach ($assertions->rules as $rule) {
                $tag = $rule->passed ? "{$green}[PASS]{$reset}" : "{$red}[FAIL]{$reset}";
                $lines[] = sprintf('  %s %-26s %sexpected:%s %-20s %sactual:%s %s', $tag, $rule->name, $dim, $reset, $rule->expected, $dim, $reset, $rule->actual);
            }
        }

        return implode(PHP_EOL, $lines) . PHP_EOL;
    }
}
