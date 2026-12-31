<?php

// Writes golden/<case>.json with the trackmydeps engine's answer for every case in cases.json.
// Usage (see README.md): php generate.php /path/to/cve-monitor-engine

declare(strict_types=1);

use App\Scanner\Lockfile\InvalidLockfileException;
use App\Scanner\Lockfile\LockfileParser;
use App\Scanner\Lockfile\Package;

require $argv[1].'/vendor/autoload.php';

$parser = new LockfileParser();
foreach (json_decode((string) file_get_contents(__DIR__.'/cases.json'), true, flags: JSON_THROW_ON_ERROR) as $case) {
    $manifest = null === $case['manifest'] ? null : (string) file_get_contents(__DIR__.'/'.$case['manifest']);
    $includes = array_map(static fn (string $file): string => (string) file_get_contents(__DIR__.'/'.$file), $case['includes'] ?? []);
    try {
        $answer = array_map(static fn (Package $p): array => [
            'ecosystem' => $p->ecosystem->value,
            'name' => $p->name,
            'version' => $p->version,
            'isDev' => $p->isDev,
            'isDirect' => $p->isDirect,
        ] + ($p->informational ? ['informational' => true] : []), $parser->parse($case['filename'] ?? basename($case['lockfile']), (string) file_get_contents(__DIR__.'/'.$case['lockfile']), $manifest, $includes));
    } catch (InvalidLockfileException $e) {
        $answer = ['error' => $e->getMessage()];
    }
    file_put_contents(__DIR__.'/golden/'.$case['name'].'.json', json_encode($answer, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)."\n");
}
