<?php

declare(strict_types=1);

namespace SiteProbe\Seo;

final readonly class HeadingNode
{
    public function __construct(
        public int $level,
        public string $text,
    ) {
    }

    /**
     * @return array{level: int, text: string}
     */
    public function toArray(): array
    {
        return [
            'level' => $this->level,
            'text' => $this->text,
        ];
    }
}
