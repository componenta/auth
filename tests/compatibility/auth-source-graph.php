<?php

declare(strict_types=1);

// Run with PHP 8.5.13+ for all targets, or select Auth packages by short name.
// Set COMPONENTA_AUTH_REPOSITORIES to a directory of local Git repositories
// to test pins before they are reachable on GitHub. On Windows, set
// COMPONENTA_AUTH_COMPOSER_PHAR if Composer has no executable on PATH.

function readManifest(string $file): array
{
    return json_decode(file_get_contents($file), true, flags: JSON_THROW_ON_ERROR);
}

function run(array $arguments, string $directory): void
{
    echo '$ ', implode(' ', $arguments), PHP_EOL;
    $process = proc_open($arguments, [STDIN, STDOUT, STDERR], $pipes, $directory);
    if (!is_resource($process)) {
        throw new RuntimeException('Cannot start ' . $arguments[0]);
    }

    $status = proc_close($process);
    if ($status !== 0) {
        throw new RuntimeException($arguments[0] . ' exited with status ' . $status);
    }
}

function checkout(string $name, string $reference, string $directory): array
{
    $localRepositories = getenv('COMPONENTA_AUTH_REPOSITORIES');
    $repository = match (true) {
        $localRepositories !== false => realpath($localRepositories . '/' . $name),
        $name === 'auth' => dirname(__DIR__, 2),
        default => 'https://github.com/componenta/' . $name . '.git',
    };
    if ($repository === false) {
        throw new RuntimeException('Local repository missing for componenta/' . $name);
    }

    run(['git', 'init', '--quiet', $directory], dirname($directory));
    run(['git', 'fetch', '--depth=1', '--no-tags', $repository, $reference], $directory);
    run(['git', 'checkout', '--quiet', '--detach', 'FETCH_HEAD'], $directory);
    if (trim((string) file_get_contents($directory . '/.git/HEAD')) !== $reference) {
        throw new RuntimeException('Unexpected checked out revision for componenta/' . $name);
    }

    $manifest = readManifest($directory . '/composer.json');
    if (($manifest['name'] ?? null) !== 'componenta/' . $name) {
        throw new RuntimeException('Unexpected package name in ' . $directory);
    }

    echo 'Checked out ', $manifest['name'], ' ', $reference, PHP_EOL;

    return $manifest;
}

function prepareSources(array $root, array $pins, string $workspace): array
{
    $pending = array_keys(($root['require'] ?? []) + ($root['require-dev'] ?? []));
    $sources = [];
    while ($pending !== []) {
        $package = array_pop($pending);
        if (!str_starts_with($package, 'componenta/') || isset($sources[$package])) {
            continue;
        }

        $name = substr($package, strlen('componenta/'));
        if (!isset($pins[$name])) {
            continue;
        }

        $pin = $pins[$name];
        if (!isset($pin['preview'])) {
            throw new RuntimeException('Specify the candidate version of dependency ' . $package);
        }

        $directory = $workspace . '/' . $name;
        $manifest = is_dir($directory)
            ? readManifest($directory . '/composer.json')
            : checkout($name, $pin['reference'], $directory);

        $sources[$package] = $pin + ['path' => realpath($directory)];
        array_push($pending, ...array_keys($manifest['require'] ?? []));
    }

    ksort($sources);
    return $sources;
}

function addSourceRepositories(array $manifest, array $sources): array
{
    if (!empty($manifest['repositories'])) {
        throw new RuntimeException('The project manifest already overrides package sources.');
    }

    foreach ($sources as $package => $source) {
        $manifest['repositories'][] = [
            'type' => 'path',
            'url' => $source['path'],
            'options' => [
                'symlink' => false,
                'reference' => 'auto',
                'versions' => [$package => $source['preview']],
            ],
        ];

        if (isset($manifest['require'][$package])) {
            $manifest['require'][$package] .= '@dev';
        } else {
            // Composer takes stability flags from the root, including for
            // candidate packages only reached through another dependency.
            $manifest['require-dev'][$package] = isset($manifest['require-dev'][$package])
                ? $manifest['require-dev'][$package] . '@dev'
                : $source['preview'];
        }
    }

    return $manifest;
}

function verifyLock(string $directory, array $sources): void
{
    $lock = readManifest($directory . '/composer.lock');
    $flags = $lock['stability-flags'];
    if ($lock['minimum-stability'] !== 'stable' || $lock['aliases'] !== []
        || array_diff_key($flags, $sources) !== [] || array_diff_key($sources, $flags) !== []) {
        throw new RuntimeException('Unexpected Composer stability flags or aliases.');
    }

    $packages = array_column([...$lock['packages'], ...$lock['packages-dev']], null, 'name');
    foreach ($sources as $name => $source) {
        $installed = $packages[$name] ?? [];
        $dist = $installed['dist'] ?? [];
        if (($installed['version'] ?? null) !== $source['preview']
            || ($dist['type'] ?? null) !== 'path'
            || realpath($dist['url'] ?? '') !== $source['path']
            || ($dist['reference'] ?? null) !== $source['reference']) {
            throw new RuntimeException('Unexpected locked source of ' . $name);
        }
        echo 'Locked ', $name, ' ', $source['preview'], ' ', $source['reference'], PHP_EOL;
    }

    foreach (array_diff_key($packages, $sources) as $name => $installed) {
        $dist = $installed['dist'] ?? [];
        if (preg_match('/\Av?\d+(?:\.\d+){1,3}(?:\+[A-Za-z0-9.-]+)?\z/', $installed['version']) !== 1
            || ($dist['type'] ?? null) === 'path') {
            throw new RuntimeException('Expected a published stable package for ' . $name);
        }
        if (str_starts_with($name, 'componenta/')
            && (($dist['type'] ?? null) !== 'zip'
                || !str_starts_with($dist['url'] ?? '', 'https://api.github.com/repos/componenta/')
                || preg_match('/\A[a-f0-9]{40}\z/', $dist['reference'] ?? '') !== 1
                || $dist['reference'] !== ($installed['source']['reference'] ?? null))) {
            throw new RuntimeException('Expected a published Componenta archive for ' . $name);
        }
    }
}

function isolatePhpTemporaryFiles(string $workspace): void
{
    $runtime = $workspace . '/runtime';
    $ini = $workspace . '/ini';
    if (!mkdir($runtime, 0700) || !mkdir($ini, 0700)) {
        throw new RuntimeException('Cannot create private PHP runtime directories.');
    }

    // Composer scripts start fresh PHP processes. Inherit the normal PHP
    // configuration while isolating PHPStan and fixture temporary files.
    $path = addcslashes(str_replace('\\', '/', $runtime), '"\\$');
    $setting = 'sys_temp_dir = "' . $path . '"' . PHP_EOL;
    $scan = getenv('PHP_INI_SCAN_DIR');
    if (file_put_contents($ini . '/auth-ci.ini', $setting) !== strlen($setting)
        || !putenv('PHP_INI_SCAN_DIR=' . ($scan === false ? '' : $scan) . PATH_SEPARATOR . $ini)) {
        throw new RuntimeException('Cannot isolate temporary files for child PHP processes.');
    }
}


function removeScratch(string $directory, string $workspace): void
{
    if (!is_dir($directory)) {
        return;
    }

    $resolved = realpath($directory);
    if ($resolved === false || ($resolved !== $workspace && !str_starts_with($resolved, $workspace . DIRECTORY_SEPARATOR))
        || str_replace('\\', '/', $resolved) !== str_replace('\\', '/', $directory)) {
        throw new RuntimeException('Unexpected scratch directory: ' . $directory);
    }

    foreach (new FilesystemIterator($resolved) as $entry) {
        $child = $entry->getPathname();
        if ($entry->isDir() && !$entry->isLink()) {
            removeScratch($child, $workspace);
            continue;
        }

        // Git marks fetched objects read-only. Windows requires clearing
        // that attribute before unlinking the private copy.
        if (PHP_OS_FAMILY === 'Windows' && !$entry->isLink() && !$entry->isWritable() && !chmod($child, 0600)) {
            throw new RuntimeException('Cannot make scratch file removable: ' . $child);
        }
        if (!unlink($child)) {
            throw new RuntimeException('Cannot remove scratch file: ' . $child);
        }
    }
    if (!rmdir($resolved)) {
        throw new RuntimeException('Cannot remove scratch directory: ' . $resolved);
    }
}

function verifyPackage(string $name, array $pins, string $workspace, string $directory, array $composer): void
{
    $manifest = checkout($name, $pins[$name]['reference'], $directory);
    run([...$composer, 'validate', '--strict'], $directory);
    $sources = prepareSources($manifest, $pins, $workspace);
    $manifest = addSourceRepositories($manifest, $sources);
    $json = json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
    if (file_put_contents($directory . '/composer.json', $json) !== strlen($json)) {
        throw new RuntimeException('Cannot write the isolated Composer manifest.');
    }

    run([...$composer, 'update', '--no-interaction', '--no-progress', '--prefer-dist'], $directory);
    verifyLock($directory, $sources);
    run([...$composer, 'check-platform-reqs'], $directory);
    run([...$composer, 'audit', '--locked', '--no-interaction'], $directory);
    run([...$composer, 'phpstan'], $directory);
    run([...$composer, 'test'], $directory);
}

$pins = readManifest(__DIR__ . '/auth-source-packages.json');
$authReference = getenv('COMPONENTA_AUTH_CHECKOUT_SHA');
if ($authReference !== false) {
    $pins['auth']['reference'] = $authReference;
}
foreach ($pins as $name => $pin) {
    if (preg_match('/\A(?:auth(?:-[a-z]+)+|auth|identity)\z/', $name) !== 1
        || preg_match('/\A[a-f0-9]{40}\z/', $pin['reference'] ?? '') !== 1
        || (isset($pin['preview']) && preg_match('/\A\d+\.\d+\.x-dev\z/', $pin['preview']) !== 1)) {
        throw new InvalidArgumentException('Invalid pin for ' . $name);
    }
}

$targets = array_diff(array_keys($pins), ['identity']);
$requested = array_slice($argv, 1);
if ($requested === ['--without-auth-app']) {
    $targets = array_diff($targets, ['auth-app']);
} elseif ($requested !== []) {
    if (array_diff($requested, $targets) !== []) {
        throw new InvalidArgumentException('Select one or more Auth packages from auth-source-packages.json.');
    }
    $targets = array_unique($requested);
}

$phar = getenv('COMPONENTA_AUTH_COMPOSER_PHAR');
$composer = $phar === false ? ['composer'] : [PHP_BINARY, $phar];
$temp = realpath(sys_get_temp_dir());
if ($temp === false) {
    throw new RuntimeException('The PHP temporary directory is unavailable.');
}
$workspace = $temp . DIRECTORY_SEPARATOR . 'cauth-' . bin2hex(random_bytes(6));
if (!mkdir($workspace, 0700)) {
    throw new RuntimeException('Cannot create an isolated workspace.');
}

$failures = [];
$directory = $workspace . DIRECTORY_SEPARATOR . 'check';
try {
    isolatePhpTemporaryFiles($workspace);
    foreach ($targets as $name) {
        echo PHP_EOL, '=== ', $name, ' ===', PHP_EOL;
        try {
            verifyPackage($name, $pins, $workspace, $directory, $composer);
            echo 'Auth source verification passed: ', $name, PHP_EOL;
        } catch (Throwable $failure) {
            fwrite(STDERR, $name . ': ' . $failure->getMessage() . PHP_EOL);
            $failures[] = $name;
        } finally {
            removeScratch($directory, $workspace);
        }
    }
} finally {
    removeScratch($workspace, $workspace);
}

if ($failures !== []) {
    fwrite(STDERR, 'Auth source verification failed: ' . implode(', ', $failures) . PHP_EOL);
    exit(1);
}

echo 'Auth source verification passed for ', count($targets), ' packages on PHP ', PHP_VERSION, PHP_EOL;
