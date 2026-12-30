<?php

declare(strict_types=1);

namespace SiteProbe\Security;

final readonly class HeaderFinding
{
    public function __construct(
        public string $header,
        public string $status,       // pass | warn | fail | info
        public string $severity,     // critical | high | medium | low | info
        public string $message,
        public ?string $value = null,
        public ?string $recommendation = null,
        public int $pointsDelta = 0,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'header' => $this->header,
            'status' => $this->status,
            'severity' => $this->severity,
            'message' => $this->message,
            'value' => $this->value,
            'recommendation' => $this->recommendation,
            'pointsDelta' => $this->pointsDelta,
        ];
    }
}
