<?php

declare(strict_types=1);

namespace SiteProbe\Crawl;

use SiteProbe\Http\UrlNormalizer;

/**
 * Parsed RFC 9309 robots.txt policy with longest-match precedence and Allow-wins tie-breaking.
 */
final class RobotsPolicy
{
    /**
     * @param array<string, list<RobotsRule>> $groups Lowercased user-agent -> rules
     * @param array<string, float> $crawlDelays Lowercased user-agent -> delay seconds
     * @param list<string> $sitemaps
     */
    public function __construct(
        public private(set) array $groups,
        public private(set) array $sitemaps = [],
        public private(set) array $crawlDelays = [],
    ) {
    }

    /**
     * Evaluate whether a URL or path is crawlable for a given User-Agent (RFC 9309 §2.2.2).
     */
    public function isAllowed(string $pathOrUrl, string $userAgent = '*'): bool
    {
        $match = $this->matchingRule($pathOrUrl, $userAgent);
        return $match === null ? true : $match->allow;
    }

    public function matchingRule(string $pathOrUrl, string $userAgent = '*'): ?RobotsRule
    {
        $path = $this->normalizePath($pathOrUrl);
        $rules = $this->rulesForAgent($userAgent);

        $bestRule = null;
        foreach ($rules as $rule) {
            if (!$rule->matches($path)) {
                continue;
            }
            if ($bestRule === null || $rule->specificity > $bestRule->specificity) {
                $bestRule = $rule;
            } elseif ($rule->specificity === $bestRule->specificity && $rule->allow && !$bestRule->allow) {
                // RFC 9309: when Allow and Disallow have identical pattern length, Allow wins.
                $bestRule = $rule;
            }
        }

        return $bestRule;
    }

    public function crawlDelay(string $userAgent = '*'): ?float
    {
        $agentKey = $this->resolveAgentKey($userAgent, array_keys($this->crawlDelays));
        return $agentKey !== null ? $this->crawlDelays[$agentKey] : null;
    }

    /**
     * @return list<RobotsRule>
     */
    public function rulesForAgent(string $userAgent): array
    {
        $agentKey = $this->resolveAgentKey($userAgent, array_keys($this->groups));
        return $agentKey !== null ? $this->groups[$agentKey] : [];
    }

    /**
     * @param list<string> $availableKeys
     */
    private function resolveAgentKey(string $userAgent, array $availableKeys): ?string
    {
        $needle = strtolower(trim($userAgent));
        // Strip version token (e.g., "Googlebot/2.1" -> "googlebot")
        if (str_contains($needle, '/')) {
            $needle = explode('/', $needle, 2)[0];
        }

        $bestMatch = null;
        $bestLength = -1;

        foreach ($availableKeys as $key) {
            if ($key === '*') {
                continue;
            }
            if ($needle === $key || str_starts_with($needle, $key)) {
                $len = strlen($key);
                if ($len > $bestLength) {
                    $bestLength = $len;
                    $bestMatch = $key;
                }
            }
        }

        if ($bestMatch !== null) {
            return $bestMatch;
        }

        return in_array('*', $availableKeys, true) ? '*' : null;
    }

    private function normalizePath(string $pathOrUrl): string
    {
        $trimmed = trim($pathOrUrl);
        if (preg_match('/^https?:\/\//i', $trimmed) === 1) {
            return UrlNormalizer::extractPathAndQuery($trimmed);
        }
        return str_starts_with($trimmed, '/') ? $trimmed : '/' . $trimmed;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $serializedGroups = [];
        foreach ($this->groups as $agent => $rules) {
            $serializedGroups[$agent] = array_map(static fn (RobotsRule $r): array => $r->toArray(), $rules);
        }

        return [
            'userAgents' => array_keys($this->groups),
            'sitemaps' => $this->sitemaps,
            'crawlDelays' => $this->crawlDelays,
            'groups' => $serializedGroups,
        ];
    }
}
