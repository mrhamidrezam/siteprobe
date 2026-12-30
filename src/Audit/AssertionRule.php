<?php

declare(strict_types=1);

namespace SiteProbe\Audit;

final readonly class AssertionRule
{
    public function __construct(
        public string $name,
        public bool $passed,
        public string $expected,
        public string $actual,
        public ?string $message = null,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'name' => $this->name,
            'passed' => $this->passed,
            'expected' => $this->expected,
            'actual' => $this->actual,
            'message' => $this->message,
        ];
    }
}
