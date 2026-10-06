<?php
/**
 * UPS migration — run once on existing instances
 * Uso: php migrate-ups.php
 */
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/db.php';

function hasColumn(PDO $pdo, string $table, string $col): bool {
    $rows = $pdo->query("SELECT name FROM pragma_table_info('{$table}')")->fetchAll(PDO::FETCH_COLUMN);
    return in_array($col, $rows);
}

function addColumn(PDO $pdo, string $table, string $col, string $def): void {
    if (hasColumn($pdo, $table, $col)) {
        echo "SKIP: $table.$col already exists\n";
        return;
    }
    $pdo->exec("ALTER TABLE `$table` ADD COLUMN `$col` $def");
    echo "OK: ALTER TABLE $table ADD COLUMN $col\n";
}

try {
    addColumn($pdo, 'servers',   'ups_managed',      'INTEGER NOT NULL DEFAULT 0');
    addColumn($pdo, 'servers',   'ups_priority',     'INTEGER NOT NULL DEFAULT 10');
    addColumn($pdo, 'servers',   'ups_last_state',   'TEXT DEFAULT NULL');
    addColumn($pdo, 'servers',   'ups_ignore_delay', 'INTEGER NOT NULL DEFAULT 0');
    addColumn($pdo, 'servers',   'ups_last_resort',  'INTEGER NOT NULL DEFAULT 0');
    addColumn($pdo, 'schedules',       'shutdown_active',  'INTEGER NOT NULL DEFAULT 0');
    addColumn($pdo, 'guest_schedules', 'shutdown_active', 'INTEGER NOT NULL DEFAULT 0');
    // Rename column 'active' → 'boot_active' if it still exists with the old name
    $gsCols = $pdo->query("SELECT name FROM pragma_table_info('guest_schedules')")->fetchAll(PDO::FETCH_COLUMN);
    if (in_array('active', $gsCols) && !in_array('boot_active', $gsCols)) {
        $pdo->exec("ALTER TABLE `guest_schedules` RENAME COLUMN `active` TO `boot_active`");
        echo "OK: guest_schedules.active renamed to boot_active\n";
    } elseif (in_array('boot_active', $gsCols)) {
        echo "SKIP: guest_schedules.boot_active already exists\n";
    }
    // Migrate: existing schedules with boot_active=1 and shutdown_time already had shutdown active
    if (in_array('shutdown_active', $pdo->query("SELECT name FROM pragma_table_info('guest_schedules')")->fetchAll(PDO::FETCH_COLUMN))) {
        $affected2 = $pdo->exec("UPDATE guest_schedules SET shutdown_active=1 WHERE boot_active=1 AND shutdown_time IS NOT NULL AND shutdown_time != '00:00:00' AND shutdown_active=0");
        echo "OK: guest_schedules shutdown_active enabled on $affected2 existing rows\n";
    }

    // Migrate: if shutdown_time was already stored, enable shutdown_active
    if (hasColumn($pdo, 'schedules', 'shutdown_active')) {
        $affected = $pdo->exec("UPDATE schedules SET shutdown_active=1 WHERE shutdown_time IS NOT NULL AND shutdown_time != '00:00:00' AND shutdown_active=0");
        echo "OK: shutdown_active enabled on $affected existing rows\n";
    }

    $pdo->exec("CREATE TABLE IF NOT EXISTS ups_events (
        id             INTEGER PRIMARY KEY,
        event          TEXT    NOT NULL,
        ups_name       TEXT    DEFAULT NULL,
        hosts_affected TEXT    DEFAULT NULL,
        status         TEXT    NOT NULL DEFAULT 'processed',
        created_at     TEXT    NOT NULL
    )");
    echo "OK: ups_events\n";

    // SQLite is always UTF-8 — no charset conversion needed
    echo "OK: settings table charset (no-op in SQLite, always UTF-8)\n";

    // Re-insert templates with correct encoding (force update existing rows)
    $templates = [
        'tpl_server_down' => "🔴 {hostname} not responding\nNo activity on {ip} since {time}. Check connectivity or hardware status.\n---\n⚠️ {hostname} offline · {date} {time}\nHost {ip} stopped responding. Could be a power cut, unexpected reboot or network failure.\n---\n{hostname} is down.\nIP: {ip} · Last seen: {time} · Check the device.",
        'tpl_server_up'   => "✅ {hostname} back online\n{ip} started responding again at {time}. All good.\n---\n🟢 {hostname} is back · {time}\nHost {ip} is online. Everything is operational.\n---\n{hostname} responding ✅\nConnectivity restored on {ip} · {datetime}",
        'tpl_schedule'    => "📅 Schedule executed · {hostname}\nAction completed at {time}. IP: {ip}\n---\n⏱ {hostname} · {time}\n{body}\n---\n🕐 Schedule · {date}\n{hostname} ({ip}) ran the scheduled action at {time}.",
        'tpl_idle'        => "💤 {hostname} shut down due to inactivity\nExtended inactivity detected. Shutdown executed at {time}.\n---\n🌙 {hostname} idle · {time}\nNo activity recorded during the configured period. Automatic shutdown performed.\n---\n💤 Idle shutdown · {hostname} ({ip})\nShut down due to inactivity. Power it on manually when needed.",
        'tpl_error'       => "❌ Error on {hostname} · {time}\n{body}\n---\n⚠️ WakeLab · issue detected\nHost: {hostname} ({ip}) · {time}\n{body}\n---\n🔧 {hostname} · {time}\n{body} Check the logs for more detail.",
        'tpl_guest_unknown' => "❓ {hostname} unknown state · {time}\n{body}\n---\n⚠️ Guest {hostname} has been in unknown state for a while · {datetime}\nCheck the hypervisor.\n---\n🔍 {hostname} not reporting state · {time}\n{body}",
    ];
    $stmt = $pdo->prepare("INSERT INTO settings (`key`, `value`, `description`) VALUES (?, ?, '') ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`");
    foreach ($templates as $k => $v) {
        $stmt->execute([$k, $v]);
        // also update the default copy
        $defKey = str_replace('tpl_', 'tpl_default_', $k);
        $stmt->execute([$defKey, $v]);
    }
    echo "OK: notification templates re-inserted with utf8mb4\n";

} catch (PDOException $e) {
    echo "ERR: " . $e->getMessage() . "\n";
}

echo "Migration complete.\n";
