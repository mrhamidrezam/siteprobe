<?php

declare(strict_types=1);

namespace SiteProbe\Seo;

use Dom\Element;
use Dom\HTMLDocument;
use SiteProbe\Http\UrlNormalizer;

/**
 * HTML5 SEO, Social Graph, JSON-LD & Accessibility analyzer powered by PHP 8.4's native \Dom\HTMLDocument.
 * Uses true UTF-8 character lengths so Persian, Arabic, CJK, and emoji metadata are measured accurately.
 */
final class HtmlSeoAnalyzer
{
    private const array RTL_LANG_PREFIXES = ['fa', 'ar', 'he', 'ur', 'ps', 'ckb', 'sd', 'yi'];

    /**
     * @param list<string> $xRobotsTagHeaders Optional HTTP X-Robots-Tag header values
     */
    public function analyze(
        string $html,
        ?string $baseUrl = null,
        array $xRobotsTagHeaders = [],
    ): SeoReport {
        $doc = HTMLDocument::createFromString($html, \LIBXML_NOERROR, 'UTF-8');

        $score = 100;
        $issues = [];

        // <html> lang & dir
        $htmlEl = $doc->documentElement;
        $lang = $htmlEl !== null ? $this->trimOrNull($htmlEl->getAttribute('lang')) : null;
        $dir = $htmlEl !== null ? $this->trimOrNull($htmlEl->getAttribute('dir')) : null;

        if ($lang === null) {
            $score -= 4;
            $issues[] = new SeoIssue('html_lang_missing', 'warning', 'Missing lang attribute on <html> element.');
        } else {
            $primaryLang = strtolower(explode('-', $lang)[0]);
            if (in_array($primaryLang, self::RTL_LANG_PREFIXES, true) && strtolower((string) $dir) !== 'rtl') {
                $score -= 3;
                $issues[] = new SeoIssue(
                    'rtl_dir_missing',
                    'warning',
                    sprintf('RTL language "%s" detected without dir="rtl" on <html>.', $lang),
                );
            }
        }

        // Charset
        $charset = null;
        $charsetEl = $doc->querySelector('meta[charset]');
        if ($charsetEl instanceof Element) {
            $charset = $this->trimOrNull($charsetEl->getAttribute('charset'));
        }
        if ($charset === null) {
            foreach ($doc->querySelectorAll('meta[http-equiv]') as $meta) {
                if ($meta instanceof Element && strtolower((string) $meta->getAttribute('http-equiv')) === 'content-type') {
                    $content = (string) $meta->getAttribute('content');
                    if (preg_match('/charset\s*=\s*([^\s;]+)/i', $content, $m) === 1) {
                        $charset = trim($m[1], "\"' ");
                        break;
                    }
                }
            }
        }
        if ($charset === null) {
            $score -= 3;
            $issues[] = new SeoIssue('charset_missing', 'warning', 'Missing <meta charset="utf-8"> declaration.');
        } elseif (strtolower($charset) !== 'utf-8') {
            $score -= 2;
            $issues[] = new SeoIssue('charset_non_utf8', 'warning', sprintf('Non-UTF-8 charset declared: "%s".', $charset));
        }

        // <title>
        $titleEl = $doc->querySelector('head title') ?? $doc->querySelector('title');
        $title = $titleEl !== null ? $this->collapseWhitespace($titleEl->textContent) : null;
        if ($title === '') {
            $title = null;
        }
        $titleLength = $title !== null ? $this->utf8Length($title) : 0;

        if ($title === null) {
            $score -= 18;
            $issues[] = new SeoIssue('title_missing', 'error', 'Missing or empty <title> element.');
        } elseif ($titleLength < 10) {
            $score -= 6;
            $issues[] = new SeoIssue('title_too_short', 'warning', sprintf('Title is very short (%d chars; ideal 15-65).', $titleLength), $title);
        } elseif ($titleLength > 65) {
            $score -= 5;
            $issues[] = new SeoIssue('title_too_long', 'warning', sprintf('Title exceeds 65 characters (%d chars) and may truncate in SERPs.', $titleLength), $title);
        }

        // Meta tags: description, viewport, robots, OpenGraph, Twitter
        $metaDescription = null;
        $viewport = null;
        $robotsDirectives = [];
        $openGraph = [];
        $twitterCard = [];

        foreach ($doc->querySelectorAll('meta') as $meta) {
            if (!$meta instanceof Element) {
                continue;
            }
            $name = strtolower(trim((string) $meta->getAttribute('name')));
            $property = strtolower(trim((string) $meta->getAttribute('property')));
            $content = $this->collapseWhitespace((string) $meta->getAttribute('content'));

            if ($name === 'description' && $metaDescription === null && $content !== '') {
                $metaDescription = $content;
            } elseif ($name === 'viewport' && $viewport === null && $content !== '') {
                $viewport = $content;
            } elseif ($name === 'robots' && $content !== '') {
                foreach (explode(',', $content) as $token) {
                    $clean = strtolower(trim($token));
                    if ($clean !== '') {
                        $robotsDirectives[] = $clean;
                    }
                }
            }

            if (str_starts_with($property, 'og:') && $content !== '') {
                $openGraph[$property] = $content;
            } elseif (str_starts_with($name, 'og:') && $content !== '' && !isset($openGraph[$name])) {
                $openGraph[$name] = $content;
            }

            if (str_starts_with($name, 'twitter:') && $content !== '') {
                $twitterCard[$name] = $content;
            } elseif (str_starts_with($property, 'twitter:') && $content !== '' && !isset($twitterCard[$property])) {
                $twitterCard[$property] = $content;
            }
        }

        // Merge HTTP X-Robots-Tag directives
        foreach ($xRobotsTagHeaders as $headerVal) {
            foreach (explode(',', $headerVal) as $token) {
                $clean = strtolower(trim($token));
                if ($clean !== '') {
                    // Strip optional bot prefix like "googlebot: noindex"
                    if (str_contains($clean, ':')) {
                        $parts = explode(':', $clean, 2);
                        $clean = trim($parts[1]);
                    }
                    if ($clean !== '') {
                        $robotsDirectives[] = $clean;
                    }
                }
            }
        }
        $robotsDirectives = array_values(array_unique($robotsDirectives));

        $descriptionLength = $metaDescription !== null ? $this->utf8Length($metaDescription) : 0;
        if ($metaDescription === null) {
            $score -= 12;
            $issues[] = new SeoIssue('description_missing', 'error', 'Missing <meta name="description"> tag.');
        } elseif ($descriptionLength < 40) {
            $score -= 5;
            $issues[] = new SeoIssue('description_too_short', 'warning', sprintf('Meta description is short (%d chars; ideal 50-160).', $descriptionLength));
        } elseif ($descriptionLength > 165) {
            $score -= 4;
            $issues[] = new SeoIssue('description_too_long', 'warning', sprintf('Meta description is long (%d chars; ideal 50-160).', $descriptionLength));
        }

        if ($viewport === null) {
            $score -= 8;
            $issues[] = new SeoIssue('viewport_missing', 'warning', 'Missing <meta name="viewport"> tag for mobile responsiveness.');
        }

        if (array_any($robotsDirectives, static fn (string $d): bool => in_array($d, ['noindex', 'none'], true))) {
            $issues[] = new SeoIssue('page_noindex', 'info', 'Page explicitly instructs crawlers not to index (noindex).', implode(', ', $robotsDirectives));
        }

        // Canonical & hreflang links
        $canonicals = [];
        $hreflangAlternates = [];
        foreach ($doc->querySelectorAll('link[rel]') as $link) {
            if (!$link instanceof Element) {
                continue;
            }
            $rels = preg_split('/\s+/', strtolower(trim((string) $link->getAttribute('rel')))) ?: [];
            $href = trim((string) $link->getAttribute('href'));
            if ($href === '') {
                continue;
            }

            if (in_array('canonical', $rels, true)) {
                $canonicals[] = $baseUrl !== null ? UrlNormalizer::resolve($baseUrl, $href) : $href;
            }

            if (in_array('alternate', $rels, true)) {
                $hreflang = $this->trimOrNull($link->getAttribute('hreflang'));
                if ($hreflang !== null) {
                    $hreflangAlternates[strtolower($hreflang)] = $baseUrl !== null ? UrlNormalizer::resolve($baseUrl, $href) : $href;
                }
            }
        }

        $canonicalUrl = $canonicals[0] ?? null;
        if ($canonicalUrl === null) {
            $score -= 8;
            $issues[] = new SeoIssue('canonical_missing', 'warning', 'Missing <link rel="canonical"> URL.');
        } elseif (count($canonicals) > 1) {
            $score -= 6;
            $issues[] = new SeoIssue('canonical_multiple', 'error', sprintf('Multiple canonical links found (%d).', count($canonicals)));
        }

        // OpenGraph completeness
        $missingOg = array_values(array_filter(
            ['og:title', 'og:description', 'og:image'],
            static fn (string $k): bool => !isset($openGraph[$k])
        ));
        if ($missingOg !== []) {
            $score -= 6;
            $issues[] = new SeoIssue(
                'opengraph_incomplete',
                'warning',
                sprintf('Incomplete OpenGraph tags; missing: %s.', implode(', ', $missingOg)),
            );
        }

        if (!isset($twitterCard['twitter:card'])) {
            $score -= 3;
            $issues[] = new SeoIssue('twitter_card_missing', 'info', 'Missing <meta name="twitter:card"> social card hint.');
        }

        // JSON-LD structured data
        $jsonLd = [];
        foreach ($doc->querySelectorAll('script[type="application/ld+json"]') as $script) {
            $raw = trim($script->textContent);
            if ($raw === '') {
                continue;
            }
            $decoded = json_decode($raw, true);
            if (json_last_error() !== JSON_ERROR_NONE || !is_array($decoded)) {
                $score -= 6;
                $err = json_last_error_msg();
                $jsonLd[] = new JsonLdEntity(validJson: false, types: [], data: null, error: $err);
                $issues[] = new SeoIssue('jsonld_invalid', 'error', sprintf('Invalid JSON-LD block: %s.', $err));
                continue;
            }
            $types = $this->extractJsonLdTypes($decoded);
            $jsonLd[] = new JsonLdEntity(validJson: true, types: $types, data: $decoded);
        }

        // Heading hierarchy (H1-H6)
        $headings = [];
        foreach ($doc->querySelectorAll('h1, h2, h3, h4, h5, h6') as $heading) {
            $level = (int) substr(strtolower($heading->tagName), 1);
            $text = $this->collapseWhitespace($heading->textContent);
            $headings[] = new HeadingNode(level: $level, text: $text);
        }

        $h1Count = count(array_filter($headings, static fn (HeadingNode $h): bool => $h->level === 1));
        if ($h1Count === 0) {
            $score -= 12;
            $issues[] = new SeoIssue('h1_missing', 'error', 'Page is missing an <h1> heading.');
        } elseif ($h1Count > 1) {
            $score -= 4;
            $issues[] = new SeoIssue('h1_multiple', 'warning', sprintf('Multiple <h1> headings found (%d); prefer a single primary <h1>.', $h1Count));
        }

        // Check skipped heading levels (e.g., H1 -> H3 without H2)
        $prevLevel = 0;
        foreach ($headings as $h) {
            if ($prevLevel > 0 && $h->level > $prevLevel + 1) {
                $score -= 2;
                $issues[] = new SeoIssue(
                    'heading_hierarchy_skip',
                    'info',
                    sprintf('Heading hierarchy jumps from <h%d> to <h%d> ("%s").', $prevLevel, $h->level, $h->text),
                );
                break;
            }
            $prevLevel = $h->level;
        }

        // Image alt attribute coverage (empty alt="" is valid decorative WCAG, only missing alt attribute fails)
        $imageCount = 0;
        $imagesMissingAlt = 0;
        foreach ($doc->querySelectorAll('img') as $img) {
            if (!$img instanceof Element) {
                continue;
            }
            $imageCount++;
            if (!$img->hasAttribute('alt')) {
                $imagesMissingAlt++;
            }
        }
        if ($imagesMissingAlt > 0) {
            $penalty = min(10, $imagesMissingAlt * 3);
            $score -= $penalty;
            $issues[] = new SeoIssue(
                'images_missing_alt',
                'warning',
                sprintf('%d of %d <img> element(s) are missing an alt attribute.', $imagesMissingAlt, $imageCount),
            );
        }

        // Visible body word count (Unicode-safe for Persian/Arabic/Latin/CJK)
        $wordCount = $this->countBodyWords($doc);

        return new SeoReport(
            score: max(0, min(100, $score)),
            title: $title,
            titleLength: $titleLength,
            metaDescription: $metaDescription,
            descriptionLength: $descriptionLength,
            canonicalUrl: $canonicalUrl,
            robotsDirectives: $robotsDirectives,
            lang: $lang,
            dir: $dir,
            charset: $charset,
            viewport: $viewport,
            openGraph: $openGraph,
            twitterCard: $twitterCard,
            hreflangAlternates: $hreflangAlternates,
            jsonLd: $jsonLd,
            headings: $headings,
            imageCount: $imageCount,
            imagesMissingAlt: $imagesMissingAlt,
            wordCount: $wordCount,
            issues: $issues,
        );
    }

    private function countBodyWords(HTMLDocument $doc): int
    {
        $body = $doc->querySelector('body');
        if ($body === null) {
            return 0;
        }

        $clone = $body->cloneNode(true);
        if ($clone instanceof Element) {
            foreach ($clone->querySelectorAll('script, style, noscript, template') as $removable) {
                $removable->parentNode?->removeChild($removable);
            }
        }

        $text = $this->collapseWhitespace($clone->textContent ?? '');
        if ($text === '') {
            return 0;
        }

        $count = preg_match_all('/[\p{L}\p{N}]+/u', $text);
        return $count === false ? 0 : $count;
    }

    /**
     * @param array<mixed> $node
     * @return list<string>
     */
    private function extractJsonLdTypes(array $node): array
    {
        $types = [];

        if (isset($node['@type'])) {
            $raw = $node['@type'];
            if (is_string($raw)) {
                $types[] = $raw;
            } elseif (is_array($raw)) {
                foreach ($raw as $item) {
                    if (is_string($item)) {
                        $types[] = $item;
                    }
                }
            }
        }

        if (isset($node['@graph']) && is_array($node['@graph'])) {
            foreach ($node['@graph'] as $child) {
                if (is_array($child)) {
                    $types = array_merge($types, $this->extractJsonLdTypes($child));
                }
            }
        }

        if (array_is_list($node)) {
            foreach ($node as $child) {
                if (is_array($child)) {
                    $types = array_merge($types, $this->extractJsonLdTypes($child));
                }
            }
        }

        return array_values(array_unique($types));
    }

    private function utf8Length(string $text): int
    {
        if (function_exists('mb_strlen')) {
            return mb_strlen($text, 'UTF-8');
        }
        $count = preg_match_all('/./u', $text);
        return $count === false ? strlen($text) : $count;
    }

    private function collapseWhitespace(string $text): string
    {
        return trim((string) preg_replace('/\s+/u', ' ', $text));
    }

    private function trimOrNull(?string $value): ?string
    {
        if ($value === null) {
            return null;
        }
        $trimmed = trim($value);
        return $trimmed === '' ? null : $trimmed;
    }
}
