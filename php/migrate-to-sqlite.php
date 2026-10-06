#!/usr/bin/env php
<?php
/**
 * migrate-to-sqlite.php — Migrates data from MySQL to SQLite
 *
 * Usage:
 *   php php/migrate-to-sqlite.php [--dry-run]
 *
 * Requires:
 *   - MySQL environment variables: WAKELAB_DB_HOST, WAKELAB_DB_PORT,
 *     WAKELAB_DB_NAME, WAKELAB_DB_USER, WAKELAB_DB_PASS
 *   - SQLite environment variable: WAKELAB_DB_PATH (destination)
 *   - WAKELAB_SECRET does NOT need to be set for this script — enc:...
 *     values (SSH passwords, API tokens) are copied byte-for-byte, still
 *     encrypted, so they keep working as long as WAKELAB_SECRET stays the
 *     same afterwards in the app itself.
 *
 * The script initializes the SQLite schema (DB.sqlite.sql) and copies all
 * MySQL tables. If the SQLite file already exists, only inserts rows that
 * do not exist (INSERT OR IGNORE).
 */

$dryRun = in_array('--dry-run', $argv ?? []);

// ── MySQL credentials ─────────────────────────────────────────
$mysqlHost = getenv('WAKELAB_DB_HOST') ?: '127.0.0.1';
$mysqlPort = getenv('WAKELAB_DB_PORT') ?: '3307';
$mysqlName = getenv('WAKELAB_DB_NAME') ?: 'wakelab';
$mysqlUser = getenv('WAKELAB_DB_USER') ?: '';
$mysqlPass = getenv('WAKELAB_DB_PASS') ?: '';

// ── SQLite path ──────────────────────────────────────────────────
$sqlitePath = getenv('WAKELAB_DB_PATH') ?: '/var/www/data/wakelab.db';
$sqliteDir  = dirname($sqlitePath);

// ── SQLite schema ────────────────────────────────────────────────
$schemaFile = __DIR__ . '/../DB.sqlite.sql';

// ────────────────────────────────────────────────────────────────
function log_msg(string $msg): void { echo '[' . date('H:i:s') . '] ' . $msg . PHP_EOL; }

function die_msg(string $msg): never {
    echo '[ERROR] ' . $msg . PHP_EOL;
    exit(1);
}

log_msg('WakeLab MySQL → SQLite migration');
log_msg($dryRun ? 'DRY-RUN mode — no changes written' : 'LIVE mode');

// ── Conectar MySQL ────────────────────────────────────────────────
try {
    $mysql = new PDO(
        "mysql:host={$mysqlHost};port={$mysqlPort};dbname={$mysqlName};charset=utf8mb4",
        $mysqlUser, $mysqlPass,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
    );
    log_msg("MySQL connected: {$mysqlHost}:{$mysqlPort}/{$mysqlName}");
} catch (PDOException $e) {
    die_msg('MySQL connection failed: ' . $e->getMessage());
}

if ($dryRun) {
    log_msg('DRY-RUN: would create SQLite at ' . $sqlitePath);
    log_msg('DRY-RUN: would apply schema from ' . $schemaFile);
} else {
    // ── Prepare directory and SQLite ─────────────────────────────────
    if (!is_dir($sqliteDir)) mkdir($sqliteDir, 0750, true);
    try {
        $sqlite = new PDO('sqlite:' . $sqlitePath, null, null, [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        $sqlite->exec('PRAGMA journal_mode=WAL');
        $sqlite->exec('PRAGMA busy_timeout=10000');
        log_msg('SQLite opened: ' . $sqlitePath);
    } catch (PDOException $e) {
        die_msg('SQLite open failed: ' . $e->getMessage());
    }

    // ── Apply schema ──────────────────────────────────────────────────
    if (!file_exists($schemaFile)) die_msg('Schema file not found: ' . $schemaFile);
    $schema = file_get_contents($schemaFile);
    try {
        $sqlite->exec($schema);
        log_msg('Schema applied: ' . $schemaFile);
    } catch (PDOException $e) {
        die_msg('Schema error: ' . $e->getMessage());
    }

    // DB.sqlite.sql itself turns FKs back ON (`PRAGMA foreign_keys=ON;`), so
    // this must run AFTER applying the schema, not before, or it has no
    // effect. Off during the insert loop below means a child row (e.g. a
    // schedule) can still land even if its parent server was skipped for
    // violating a constraint that didn't exist under MySQL — better to keep
    // the data and flag it than to cascade-lose it silently.
    $sqlite->exec('PRAGMA foreign_keys=OFF');
}

// ── Tables to migrate (order respects FKs) ───────────────────────
$tables = [
    'servers',
    'api_tokens',
    'schedules',
    'idle_config',
    'events',
    'ups_events',
    'settings',
    'guest_schedules',
    'guest_idle',
    'guest_meta',
    'usuarios',
    'wake_proxies',
    'host_sessions',
    'push_subscriptions',
];

foreach ($tables as $table) {
    try {
        $rows = $mysql->query("SELECT * FROM `{$table}`")->fetchAll();
    } catch (PDOException $e) {
        log_msg("SKIP {$table}: " . $e->getMessage());
        continue;
    }

    $count = count($rows);
    if ($count === 0) {
        log_msg("{$table}: 0 rows — skip");
        continue;
    }

    if ($dryRun) {
        log_msg("DRY-RUN: would insert {$count} rows into {$table}");
        continue;
    }

    $cols     = array_keys($rows[0]);
    $colList  = implode(', ', array_map(fn($c) => "`{$c}`", $cols));
    $placeholders = implode(', ', array_fill(0, count($cols), '?'));
    $sql      = "INSERT OR IGNORE INTO `{$table}` ({$colList}) VALUES ({$placeholders})";
    $stmt     = $sqlite->prepare($sql);

    $inserted = 0;
    $skipped  = [];
    $sqlite->beginTransaction();
    foreach ($rows as $row) {
        try {
            $stmt->execute(array_values($row));
            // OR IGNORE resolves a NOT NULL/UNIQUE/CHECK violation by
            // silently doing nothing — no exception, rowCount()=0 is the
            // only signal. Without checking it, a row that no longer fits
            // the new SQLite schema (e.g. a NULL in a column that's NOT
            // NULL now) just vanishes with nothing but a lower final count.
            if ($stmt->rowCount() > 0) {
                $inserted++;
            } else {
                $skipped[] = $row['id'] ?? $row[$cols[0]] ?? '?';
            }
        } catch (PDOException $e) {
            log_msg("  ROW ERROR in {$table}: " . $e->getMessage());
        }
    }
    $sqlite->commit();
    log_msg("{$table}: {$inserted}/{$count} rows inserted");
    if ($skipped) {
        log_msg("  SKIPPED in {$table} (violated a constraint — check manually): id=" . implode(',', $skipped));
    }
}

if (!$dryRun) {
    $sqlite->exec('PRAGMA foreign_keys=ON');
    log_msg('Migration complete: ' . $sqlitePath);
} else {
    log_msg('DRY-RUN complete — nothing written');
}
