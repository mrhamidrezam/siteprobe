<?php

declare(strict_types=1);

namespace SiteProbe\Security;

final class SecurityReport
{
    public SecurityGrade $grade {
        get => SecurityGrade::fromScore($this->score);
    }

    public int $passedCount {
        get => count(array_filter($this->findings, static fn (HeaderFinding $f): bool => $f->status === 'pass'));
    }

    public int $warningCount {
        get => count(array_filter($this->findings, static fn (HeaderFinding $f): bool => $f->status === 'warn'));
    }

    public int $failedCount {
        get => count(array_filter($this->findings, static fn (HeaderFinding $f): bool => $f->status === 'fail'));
    }

    /**
     * @param list<HeaderFinding> $findings
     * @param array<string, string> $leakyHeaders
     * @param array<string, list<string>> $cspDirectives
     * @param array<string, mixed>|null $hstsDetails
     */
    public function __construct(
        public private(set) int $score,
        public private(set) array $findings,
        public private(set) array $leakyHeaders = [],
        public private(set) array $cspDirectives = [],
        public private(set) ?array $hstsDetails = null,
    ) {
        $this->score = max(0, min(100, $this->score));
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'score' => $this->score,
            'grade' => $this->grade->value,
            'passedCount' => $this->passedCount,
            'warningCount' => $this->warningCount,
            'failedCount' => $this->failedCount,
            'leakyHeaders' => $this->leakyHeaders,
            'hstsDetails' => $this->hstsDetails,
            'cspDirectives' => $this->cspDirectives,
            'findings' => array_map(static fn (HeaderFinding $f): array => $f->toArray(), $this->findings),
        ];
    }
}
