<?php

declare(strict_types=1);

namespace SiteProbe\Reporting;

use SiteProbe\Audit\AssertionResult;
use SiteProbe\Audit\SiteAuditReport;

final class JsonReporter
{
    public function render(SiteAuditReport $report, ?AssertionResult $assertions = null, bool $pretty = true): string
    {
        $payload = $report->toArray();
        if ($assertions !== null) {
            $payload['assertions'] = $assertions->toArray();
        }

        $flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES;
        if ($pretty) {
            $flags |= JSON_PRETTY_PRINT;
        }

        return json_encode($payload, $flags | JSON_THROW_ON_ERROR);
    }
}
