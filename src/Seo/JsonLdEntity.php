<?php

declare(strict_types=1);

namespace SiteProbe\Seo;

final readonly class JsonLdEntity
{
    /**
     * @param list<string> $types
     * @param array<string, mixed>|list<mixed>|null $data
     */
    public function __construct(
        public bool $validJson,
        public array $types,
        public ?array $data,
        public ?string $error = null,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'validJson' => $this->validJson,
            'types' => $this->types,
            'error' => $this->error,
        ];
    }
}
