<?php

declare(strict_types=1);

namespace SiteProbe\Http;

final readonly class RedirectHop
{
    public function __construct(
        public string $url,
        public int $statusCode,
        public ?string $location,
        public float $latencyMs,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'url' => $this->url,
            'statusCode' => $this->statusCode,
            'location' => $this->location,
            'latencyMs' => round($this->latencyMs, 2),
        ];
    }
}
