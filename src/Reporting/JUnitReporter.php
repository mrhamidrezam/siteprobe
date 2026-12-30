<?php

declare(strict_types=1);

namespace SiteProbe\Reporting;

use SiteProbe\Audit\AssertionResult;
use SiteProbe\Audit\SiteAuditReport;

/**
 * Generates standard JUnit XML reports consumable by GitHub Actions, GitLab CI, and Jenkins.
 */
final class JUnitReporter
{
    public function render(SiteAuditReport $report, AssertionResult $assertions): string
    {
        $total = count($assertions->rules);
        $failures = $assertions->failedCount;
        $seconds = round($report->totalLatencyMs / 1000, 4);

        $lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            sprintf(
                '<testsuites tests="%d" failures="%d" time="%.4f">',
                $total,
                $failures,
                $seconds,
            ),
            sprintf(
                '  <testsuite name="SiteProbe: %s" tests="%d" failures="%d" time="%.4f">',
                $this->escape($report->finalUrl),
                $total,
                $failures,
                $seconds,
            ),
        ];

        foreach ($assertions->rules as $rule) {
            if ($rule->passed) {
                $lines[] = sprintf(
                    '    <testcase classname="%s" name="%s" />',
                    $this->escape($report->finalUrl),
                    $this->escape($rule->name),
                );
            } else {
                $lines[] = sprintf(
                    '    <testcase classname="%s" name="%s">',
                    $this->escape($report->finalUrl),
                    $this->escape($rule->name),
                );
                $lines[] = sprintf(
                    '      <failure message="%s">Expected: %s | Actual: %s</failure>',
                    $this->escape($rule->message ?? 'Assertion failed'),
                    $this->escape($rule->expected),
                    $this->escape($rule->actual),
                );
                $lines[] = '    </testcase>';
            }
        }

        $lines[] = '  </testsuite>';
        $lines[] = '</testsuites>';

        return implode("\n", $lines) . "\n";
    }

    private function escape(string $value): string
    {
        return htmlspecialchars($value, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    }
}
