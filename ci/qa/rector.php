<?php

declare(strict_types=1);

use Rector\Config\RectorConfig;

return RectorConfig::configure()
    ->withPaths([
         __DIR__ . '/../../src',
    ])
    ->withPhpSets()
    ->withAttributesSets(all: true)
    ->withComposerBased(phpunit: true, symfony: true)
    ->withTypeCoverageLevel(10)
    ->withDeadCodeLevel(10)
    ->withCodeQualityLevel(10)
    ->withSkip([
        \Rector\Php84\Rector\MethodCall\NewMethodCallWithoutParenthesesRector::class,
        // symfony/console is optional, and importing its Command exceeds PHPMD's coupling limit
        \Rector\Php55\Rector\String_\StringClassNameToClassConstantRector::class => [
            __DIR__ . '/../../src/DependencyInjection/SurfnetSamlExtension.php',
        ],
    ]);
