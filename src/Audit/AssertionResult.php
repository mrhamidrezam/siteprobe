<?php

declare(strict_types=1);

namespace SiteProbe\Audit;

final class AssertionResult
{
    public bool $passed {
        get => array_all($this->rules, static fn (AssertionRule $r): bool => $r->passed);
    }

    public int $passedCount {
        get => count(array_filter($this->rules, static fn (AssertionRule $r): bool => $r->passed));
    }

    public int $failedCount {
        get => count(array_filter($this->rules, static fn (AssertionRule $r): bool => !$r->passed));
    }

    /**
     * @param list<AssertionRule> $rules
     */
    public function __construct(
        public private(set) string $targetUrl,
        public private(set) array $rules,
    ) {
    }

    /**
     * @return list<AssertionRule>
     */
    public function failures(): array
    {
        return array_values(array_filter($this->rules, static fn (AssertionRule $r): bool => !$r->passed));
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'targetUrl' => $this->targetUrl,
            'passed' => $this->passed,
            'totalRules' => count($this->rules),
            'passedCount' => $this->passedCount,
            'failedCount' => $this->failedCount,
            'rules' => array_map(static fn (AssertionRule $r): array => $r->toArray(), $this->rules),
        ];
    }
}
