<?php

declare(strict_types=1);

namespace SiteProbe\Seo;

final readonly class SeoIssue
{
    public function __construct(
        public string $code,
        public string $severity, // error | warning | info
        public string $message,
        public ?string $detail = null,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'code' => $this->code,
            'severity' => $this->severity,
            'message' => $this->message,
            'detail' => $this->detail,
        ];
    }
}
