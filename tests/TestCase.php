<?php

declare(strict_types=1);

namespace SiteProbe\Tests;

use RuntimeException;
use Throwable;

abstract class TestCase
{
    public int $assertions = 0;

    protected function assertTrue(bool $condition, string $message = ''): void
    {
        $this->assertions++;
        if (!$condition) {
            throw new RuntimeException($message !== '' ? $message : 'Expected condition to be true.');
        }
    }

    protected function assertFalse(bool $condition, string $message = ''): void
    {
        $this->assertions++;
        if ($condition) {
            throw new RuntimeException($message !== '' ? $message : 'Expected condition to be false.');
        }
    }

    protected function assertSame(mixed $expected, mixed $actual, string $message = ''): void
    {
        $this->assertions++;
        if ($expected !== $actual) {
            $prefix = $message !== '' ? $message . ' — ' : '';
            throw new RuntimeException(sprintf(
                '%sExpected %s, got %s.',
                $prefix,
                var_export($expected, true),
                var_export($actual, true),
            ));
        }
    }

    protected function assertContains(string $needle, string $haystack, string $message = ''): void
    {
        $this->assertions++;
        if (!str_contains($haystack, $needle)) {
            $prefix = $message !== '' ? $message . ' — ' : '';
            throw new RuntimeException(sprintf('%sExpected string to contain "%s".', $prefix, $needle));
        }
    }

    protected function assertGreaterThanOrEqual(int|float $expected, int|float $actual, string $message = ''): void
    {
        $this->assertions++;
        if ($actual < $expected) {
            $prefix = $message !== '' ? $message . ' — ' : '';
            throw new RuntimeException(sprintf('%sExpected >= %s, got %s.', $prefix, (string) $expected, (string) $actual));
        }
    }

    /**
     * @param class-string<Throwable> $exceptionClass
     */
    protected function assertThrows(string $exceptionClass, callable $fn, string $message = ''): Throwable
    {
        $this->assertions++;
        try {
            $fn();
        } catch (Throwable $e) {
            if ($e instanceof $exceptionClass) {
                return $e;
            }
            throw new RuntimeException(sprintf(
                'Expected exception %s, got %s (%s).',
                $exceptionClass,
                $e::class,
                $e->getMessage(),
            ), 0, $e);
        }

        throw new RuntimeException($message !== '' ? $message : sprintf('Expected exception %s was not thrown.', $exceptionClass));
    }
}
