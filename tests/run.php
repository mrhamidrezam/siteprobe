<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/autoload.php';
require_once __DIR__ . '/TestCase.php';

$testFiles = glob(__DIR__ . '/*Test.php') ?: [];
sort($testFiles);

$totalTests = 0;
$totalAssertions = 0;
$failures = [];

$started = hrtime(true);

foreach ($testFiles as $file) {
    require_once $file;
    $className = 'SiteProbe\\Tests\\' . basename($file, '.php');
    if (!class_exists($className)) {
        continue;
    }

    $reflection = new ReflectionClass($className);
    foreach ($reflection->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
        if (!str_starts_with($method->getName(), 'test')) {
            continue;
        }
        $totalTests++;
        /** @var \SiteProbe\Tests\TestCase $instance */
        $instance = $reflection->newInstance();
        try {
            $method->invoke($instance);
            $totalAssertions += $instance->assertions;
            echo sprintf("  [PASS] %s::%s (%d assertions)\n", $reflection->getShortName(), $method->getName(), $instance->assertions);
        } catch (Throwable $e) {
            $failures[] = [
                'test' => $reflection->getShortName() . '::' . $method->getName(),
                'error' => $e->getMessage(),
                'location' => basename($e->getFile()) . ':' . $e->getLine(),
            ];
            echo sprintf("  [FAIL] %s::%s — %s\n", $reflection->getShortName(), $method->getName(), $e->getMessage());
        }
    }
}

$elapsedMs = (hrtime(true) - $started) / 1_000_000;
echo str_repeat('-', 72) . "\n";
echo sprintf(
    "Tests: %d | Assertions: %d | Failures: %d | Time: %.2f ms\n",
    $totalTests,
    $totalAssertions,
    count($failures),
    $elapsedMs,
);

if ($failures !== []) {
    echo "\nFailure Summary:\n";
    foreach ($failures as $failure) {
        echo sprintf("  - %s (%s): %s\n", $failure['test'], $failure['location'], $failure['error']);
    }
    exit(1);
}

exit(0);
