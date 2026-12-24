<?php

declare(strict_types=1);

namespace Componenta\Auth\IntegrationTests;

use Componenta\Auth\Session\Database\Tests\Support\MySqlDatabaseFixture;
use Componenta\Auth\Session\Database\Tests\Support\PostgresDatabaseFixture;
use Composer\InstalledVersions;
use Cycle\Database\DatabaseInterface;

function storagePackagePath(string $package): string
{
    $path = InstalledVersions::getInstallPath('componenta/' . $package);
    if ($path === null) {
        throw new \RuntimeException('Expected an installed storage fixture package: ' . $package);
    }

    return $path;
}

require_once storagePackagePath('auth-session-database') . '/tests/Support/MySqlDatabaseFixture.php';
require_once storagePackagePath('auth-session-database') . '/tests/Support/PostgresDatabaseFixture.php';

function databaseAvailable(string $engine): bool
{
    return $engine === 'mysql' ? MySqlDatabaseFixture::available() : PostgresDatabaseFixture::available();
}

function database(string $engine): DatabaseInterface
{
    $db = $engine === 'mysql' ? MySqlDatabaseFixture::create() : PostgresDatabaseFixture::create();
    if ($engine === 'mysql') {
        $db->execute('SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        $db->execute('SET SESSION innodb_lock_wait_timeout = 15');
    } else {
        $db->execute("SET lock_timeout = '15s'");
    }
    return $db->withPrefix('race_');
}

/** Separate process/connection; no inherited PDO sockets or timing-based success claims. */
final class Worker
{
    private mixed $process = null;
    private array $pipes = [];
    private string $events;
    private int $offset = 0;
    public int $backendId;

    public function __construct(array $input)
    {
        // A Windows process pipe can block even after stream_set_blocking(false).
        // Keep events in a per-worker file so polling never waits for the next barrier.
        $events = tempnam(sys_get_temp_dir(), 'auth-events-');
        if ($events === false) {
            throw new \RuntimeException('Cannot create storage worker event file.');
        }
        $this->events = $events;
        $this->process = proc_open([PHP_BINARY, __DIR__ . '/storage-worker.php'], [
            0 => ['pipe', 'r'], 1 => ['file', $events, 'ab'], 2 => ['pipe', 'w'],
        ], $this->pipes);
        if (!is_resource($this->process)) {
            unlink($events);
            throw new \RuntimeException('Cannot start isolated storage worker.');
        }
        try {
            fwrite($this->pipes[0], json_encode($input, JSON_THROW_ON_ERROR) . "\n");
            $event = $this->awaitEvent();
            if (($event['event'] ?? null) !== 'ready') {
                throw new \RuntimeException('Storage worker was not ready: ' . json_encode($event));
            }
            $this->backendId = $event['backendId'];
        } catch (\Throwable $error) {
            $this->close();
            throw $error;
        }
    }

    public function poll(): ?array
    {
        $events = file_get_contents($this->events, offset: $this->offset);
        if ($events === false) {
            throw new \RuntimeException('Cannot read storage worker events.');
        }
        $position = strpos($events, "\n");
        if ($position === false) {
            return null;
        }
        $line = substr($events, 0, $position);
        $this->offset += $position + 1;
        return json_decode($line, true, 32, JSON_THROW_ON_ERROR);
    }

    public function awaitEvent(): array
    {
        $deadline = microtime(true) + 20;
        do {
            if (($event = $this->poll()) !== null) {
                return $event;
            }
            $status = proc_get_status($this->process);
            if (!$status['running']) {
                // The worker may have finished between the last poll and the status check.
                return $this->poll() ?? throw new \RuntimeException('Storage worker exited: ' . stream_get_contents($this->pipes[2]));
            }
            usleep(10_000);
        } while (microtime(true) < $deadline);
        throw new \RuntimeException('Storage worker barrier timed out.');
    }

    public function release(): void
    {
        fwrite($this->pipes[0], "release\n");
        fflush($this->pipes[0]);
    }

    /** Wait for a real database lock, or a completed concurrent operation. */
    public function blockedOrFinished(DatabaseInterface $db, string $engine): ?array
    {
        $deadline = microtime(true) + 10;
        do {
            if (($event = $this->poll()) !== null) {
                return $event;
            }
            $sql = $engine === 'mysql'
                ? 'SELECT 1 FROM performance_schema.data_lock_waits w JOIN performance_schema.threads t ON t.THREAD_ID = w.REQUESTING_THREAD_ID WHERE t.PROCESSLIST_ID = ?'
                : "SELECT 1 FROM pg_stat_activity WHERE pid = ? AND wait_event_type = 'Lock'";
            if ($db->query($sql, [$this->backendId])->fetch() !== false) {
                return null;
            }
            usleep(20_000);
        } while (microtime(true) < $deadline);
        throw new \RuntimeException('No observable lock wait or completion from contender.');
    }

    public function close(): void
    {
        if (!is_resource($this->process)) {
            return;
        }
        foreach ($this->pipes as $pipe) {
            fclose($pipe);
        }
        if (proc_get_status($this->process)['running']) {
            proc_terminate($this->process);
        }
        proc_close($this->process);
        $this->process = null;
        unlink($this->events);
    }

    public function __destruct() { $this->close(); }
}
