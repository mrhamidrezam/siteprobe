<?php

declare(strict_types=1);

namespace SiteProbe\Crawl;

/**
 * Single Allow/Disallow rule compiled according to RFC 9309 wildcard semantics (* and $).
 */
final readonly class RobotsRule
{
    public string $regex;
    public int $specificity;

    public function __construct(
        public bool $allow,
        public string $pattern,
    ) {
        $this->specificity = strlen($pattern);
        $this->regex = self::compilePattern($pattern);
    }

    public function matches(string $pathAndQuery): bool
    {
        if ($this->pattern === '') {
            return false;
        }
        return preg_match($this->regex, $pathAndQuery) === 1;
    }

    private static function compilePattern(string $pattern): string
    {
        if ($pattern === '') {
            return '/^$/';
        }

        $anchorEnd = str_ends_with($pattern, '$');
        $core = $anchorEnd ? substr($pattern, 0, -1) : $pattern;

        $parts = explode('*', $core);
        $escaped = array_map(static fn (string $part): string => preg_quote($part, '#'), $parts);
        $expr = '^' . implode('.*', $escaped) . ($anchorEnd ? '$' : '');

        return '#' . $expr . '#';
    }

    /**
     * @return array{directive: string, pattern: string}
     */
    public function toArray(): array
    {
        return [
            'directive' => $this->allow ? 'Allow' : 'Disallow',
            'pattern' => $this->pattern,
        ];
    }
}
