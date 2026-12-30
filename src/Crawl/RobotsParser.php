<?php

declare(strict_types=1);

namespace SiteProbe\Crawl;

/**
 * RFC 9309 compliant robots.txt parser.
 */
final class RobotsParser
{
    public function parse(string $content): RobotsPolicy
    {
        // Strip UTF-8 BOM if present
        if (str_starts_with($content, "\xEF\xBB\xBF")) {
            $content = substr($content, 3);
        }

        $groups = [];
        $crawlDelays = [];
        $sitemaps = [];

        /** @var list<string> $currentAgents */
        $currentAgents = [];
        $seenRuleInGroup = false;

        $lines = preg_split('/\r\n|\r|\n/', $content) ?: [];

        foreach ($lines as $rawLine) {
            // Strip inline comments
            $hashPos = strpos($rawLine, '#');
            $line = trim($hashPos === false ? $rawLine : substr($rawLine, 0, $hashPos));
            if ($line === '') {
                continue;
            }

            $colon = strpos($line, ':');
            if ($colon === false) {
                continue;
            }

            $directive = strtolower(trim(substr($line, 0, $colon)));
            $value = trim(substr($line, $colon + 1));

            if ($directive === 'user-agent') {
                if ($value === '') {
                    continue;
                }
                if ($seenRuleInGroup) {
                    $currentAgents = [];
                    $seenRuleInGroup = false;
                }
                $agent = strtolower($value);
                $currentAgents[] = $agent;
                $groups[$agent] ??= [];
                continue;
            }

            if ($directive === 'sitemap') {
                if ($value !== '' && !in_array($value, $sitemaps, true)) {
                    $sitemaps[] = $value;
                }
                continue;
            }

            if ($currentAgents === []) {
                continue;
            }

            if ($directive === 'allow' || $directive === 'disallow') {
                $seenRuleInGroup = true;
                if ($value === '') {
                    // Empty Disallow/Allow imposes no restriction
                    continue;
                }
                $rule = new RobotsRule(allow: $directive === 'allow', pattern: $value);
                foreach ($currentAgents as $agent) {
                    $groups[$agent][] = $rule;
                }
            } elseif ($directive === 'crawl-delay' && is_numeric($value)) {
                $seenRuleInGroup = true;
                $delay = max(0.0, (float) $value);
                foreach ($currentAgents as $agent) {
                    $crawlDelays[$agent] = $delay;
                }
            }
        }

        return new RobotsPolicy(
            groups: $groups,
            sitemaps: $sitemaps,
            crawlDelays: $crawlDelays,
        );
    }
}
