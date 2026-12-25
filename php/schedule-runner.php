#!/usr/bin/env php
<?php
$projectRoot = __DIR__;

// ── Process lock — prevents simultaneous cron executions ─────────
$_runnerLock = fopen(sys_get_temp_dir() . '/wakelab-schedule-runner.lock', 'c');
if (!$_runnerLock || !flock($_runnerLock, LOCK_EX | LOCK_NB)) {
    echo '[' . gmdate('Y-m-d H:i:s') . '] [info] schedule-runner already running — exiting' . PHP_EOL;
    exit(0);
}

require $projectRoot . '/db.php';
require_once $projectRoot . '/hyp_client.php';
require_once $projectRoot . '/pve.php';
require_once $projectRoot . '/pbs.php';
require_once $projectRoot . '/truenas.php';
require_once $projectRoot . '/omv.php';
require_once $projectRoot . '/notify.php';
require_once $projectRoot . '/guards.php';

function pushSchedule(PDO $pdo, string $hostname, string $action, string $time): void {
    $isShut = $action !== 'boot';
    $icon   = '⏰';
    $verb   = $isShut ? 'Shutdown signal sent' : 'Boot signal sent';
    $srvRow = $pdo->prepare("SELECT id, ip FROM servers WHERE hostname=? LIMIT 1");
    $srvRow->execute([$hostname]);
    $srv    = $srvRow->fetch(PDO::FETCH_ASSOC) ?: [];
    $ip     = (string)($srv['ip'] ?? '');
    $srvId  = (int)($srv['id']   ?? 0);
    WakeNotify::notifyAll($pdo, [
        'title'          => "$icon $hostname — schedule $time",
        'body'           => "$verb to $hostname",
        'hostname'       => $hostname,
        'ip'             => $ip,
        'pending_action' => $isShut ? 'schedule_shutdown' : 'schedule_wol',
        'tag'            => 'schedule-' . $hostname,
        'url'            => './',
    ], 'schedule', $srvId);
}

function dbWrite(PDO $pdo, string $sql, array $params = []): void {
    for ($i = 0; $i < 8; $i++) {
        try {
            $pdo->prepare($sql)->execute($params);
            return;
        } catch (PDOException $e) {
            if ($i < 7 && str_contains($e->getMessage(), 'database is locked')) {
                usleep(500_000);
                continue;
            }
            error_log('[WakeLab] dbWrite: ' . $e->getMessage() . ' | sql=' . $sql);
            return;
        }
    }
}

function setPendingAction(PDO $pdo, int $srvId, string $action): void {
    $val = json_encode(['action' => $action, 'ts' => time()]);
    dbWrite($pdo, "INSERT INTO settings (`key`,`value`) VALUES (?,?) ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`",
        ['pa_' . $srvId, $val]);
}

const LOCK_TTL      = 30;
const LOCK_PRIORITY = ['manual' => 1, 'schedule' => 2, 'idle' => 3];

function tryAcquireLock(PDO $pdo, int $srvId, string $source): bool {
    $key  = 'lock_' . $srvId;
    $prio = LOCK_PRIORITY[$source] ?? 1;

    // BEGIN IMMEDIATE takes SQLite's single write lock right away, serializing
    // this whole check-then-set against every other process touching this
    // same lock_{id} row (this file's own cron run AND concurrent php/api.php
    // requests, e.g. a manual shutdown click). Without it, two processes could
    // both read "no active lock" before either had written theirs, and both
    // proceed — this is what actually happened: it's a plain SELECT-then-INSERT
    // with no transaction, not atomic across processes on its own.
    $pdo->exec('BEGIN IMMEDIATE');
    try {
        $row = $pdo->prepare("SELECT `value` FROM settings WHERE `key`=?");
        $row->execute([$key]);
        $existing = $row->fetchColumn();
        if ($existing) {
            $lock = json_decode($existing, true);
            $age  = time() - ($lock['ts'] ?? 0);
            if ($age < LOCK_TTL) {
                $existingPrio = LOCK_PRIORITY[$lock['source'] ?? 'manual'] ?? 1;
                if ($prio <= $existingPrio) { $pdo->exec('COMMIT'); return false; }
            }
        }
        $val = json_encode(['source' => $source, 'ts' => time()]);
        $pdo->prepare("INSERT INTO settings (`key`,`value`) VALUES (?,?) ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`")
            ->execute([$key, $val]);
        $pdo->exec('COMMIT');
        return true;
    } catch (Throwable $e) {
        $pdo->exec('ROLLBACK');
        error_log('[WakeLab] tryAcquireLock: ' . $e->getMessage());
        return false;
    }
}

function releaseLock(PDO $pdo, int $srvId): void {
    dbWrite($pdo, "DELETE FROM settings WHERE `key`=?", ['lock_' . $srvId]);
}

// TZ: DB takes priority over env var (container env var may be UTC even if the user configures a different one)
$tzFinal = '';
try {
    $tzRow = $pdo->prepare("SELECT `value` FROM settings WHERE `key`='timezone'");
    $tzRow->execute();
    $tzFinal = (string)($tzRow->fetchColumn() ?: '');
} catch (Throwable) {}
if (!$tzFinal) $tzFinal = getenv('TZ') ?: 'UTC';
date_default_timezone_set($tzFinal);
$tz = new DateTimeZone($tzFinal);
$now     = new DateTime('now', $tz);
$nowTime = $now->format('H:i');   // Exact HH:MM — schedules are always :00 or :30
$dayMap  = ['Mon'=>'mon','Tue'=>'tue','Wed'=>'wed','Thu'=>'thu','Fri'=>'fri','Sat'=>'sat','Sun'=>'sun'];
$todayKey = $dayMap[$now->format('D')] ?? '';

echo '[' . gmdate('Y-m-d H:i:s') . '] [tick] runner OK — hora local: ' . $nowTime . PHP_EOL;

// ── Helpers ─────────────────────────────────────────────────

function logEv(PDO $pdo, ?int $srvId, string $level, string $msg): void {
	$ts = gmdate('Y-m-d H:i:s');
	echo "[$ts] [$level] $msg\n";
	dbWrite($pdo, "INSERT INTO events (server_id,level,message,timestamp) VALUES (?,?,?,?)", [$srvId, $level, $msg, $ts]);
}

function getSettingVal(PDO $pdo, string $key, string $default = ''): string {
	$st = $pdo->prepare("SELECT `value` FROM settings WHERE `key`=?");
	$st->execute([$key]);
	$v = $st->fetchColumn();
	return $v !== false ? (string)$v : $default;
}

function isSafeHost(string $host): bool {
	return (bool)(filter_var($host, FILTER_VALIDATE_IP)
			   || preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/', $host));
}

function sendWOL(string $mac, string $broadcast = '255.255.255.255'): bool {
	if (!function_exists('socket_create')) return false;
	$mac = str_replace([':', '-'], '', $mac);
	if (strlen($mac) !== 12) return false;
	$packet = str_repeat(chr(0xFF), 6) . str_repeat(pack('H*', $mac), 16);
	$sock   = @socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
	if (!$sock) return false;
	socket_set_option($sock, SOL_SOCKET, SO_BROADCAST, 1);
	$result = socket_sendto($sock, $packet, strlen($packet), 0, $broadcast, 9);
	socket_close($sock);
	return $result !== false;
}

function sshCommand(string $ip, string $cmd): string {
	if (!isSafeHost($ip)) return "Error: invalid host: {$ip}";
	$ssh = "ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o BatchMode=yes "
		 . escapeshellarg("root@{$ip}") . " " . escapeshellarg($cmd) . " 2>&1";
	return shell_exec($ssh) ?? '';
}

/** SSH with username/password or public key using credentials stored in settings. */
function sshShutdown(PDO $pdo, int $srvId, string $ip, string $hvType = ''): string {
	if (!isSafeHost($ip)) return "Error: invalid host: {$ip}";

	// Load saved SSH credentials (same as deploy_idle_script)
	$rows = $pdo->query(
		"SELECT `key`, value FROM settings
		 WHERE `key` IN ('srv_{$srvId}_ssh_user','srv_{$srvId}_ssh_pass','srv_{$srvId}_ssh_port')"
	)->fetchAll();
	$creds = array_column($rows, 'value', 'key');

	$sshUser = wlDecrypt($creds["srv_{$srvId}_ssh_user"] ?? '');
	$sshPass = wlDecrypt($creds["srv_{$srvId}_ssh_pass"] ?? '');
	$sshPort = intval($creds["srv_{$srvId}_ssh_port"] ?? 22) ?: 22;

	// Command according to OS
	if ($hvType === 'windows') {
		$shutCmd = 'shutdown /s /t 0';
	} else {
		$shutCmd = ($sshUser && $sshUser !== 'root')
			? 'sudo /sbin/shutdown -h now "wakelab: schedule shutdown"'
			: '/sbin/shutdown -h now "wakelab: schedule shutdown"';
	}

	$portArg = $sshPort !== 22 ? " -p {$sshPort}" : '';
	$keyArg  = file_exists('/var/www/.ssh/id_ed25519') ? ' -i /var/www/.ssh/id_ed25519' : '';

	if ($sshUser && $sshPass) {
		// Password authentication (sshpass)
		$sshpassBin = trim((string)shell_exec('which sshpass 2>/dev/null'));
		if (!$sshpassBin) return 'Error: sshpass not available';
		$user = $sshUser ?: 'root';
		$ssh  = $sshpassBin . ' -p ' . escapeshellarg($sshPass)
			  . ' ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5' . $portArg
			  . ' ' . escapeshellarg("{$user}@{$ip}")
			  . ' ' . escapeshellarg($shutCmd) . ' 2>&1';
	} elseif ($sshUser) {
		// Public key, custom user
		$ssh = 'ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o BatchMode=yes' . $keyArg . $portArg
			 . ' ' . escapeshellarg("{$sshUser}@{$ip}")
			 . ' ' . escapeshellarg($shutCmd) . ' 2>&1';
	} else {
		// Fallback: root + WakeLab public key
		$ssh = 'ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o BatchMode=yes' . $keyArg . $portArg
			 . ' ' . escapeshellarg("root@{$ip}")
			 . ' ' . escapeshellarg($shutCmd) . ' 2>&1';
	}

	return shell_exec($ssh) ?? '';
}

function pingHost(string $ip): bool {
	if (!isSafeHost($ip)) return false;
	// Try ping first, fall back to TCP if not available
	$pingBin = trim((string)shell_exec('which ping 2>/dev/null'));
	if ($pingBin) {
		$out = shell_exec("ping -c1 -W2 " . escapeshellarg($ip) . " 2>/dev/null");
		return str_contains((string)$out, '1 received') || str_contains((string)$out, '1 packets received');
	}
	// Fallback TCP: probar puertos comunes
	foreach ([22, 80, 443, 8006, 8007] as $port) {
		$sock = @fsockopen($ip, $port, $errno, $errstr, 2);
		if ($sock) { fclose($sock); return true; }
	}
	return false;
}

// Despierta un server de la cola UPS: VM/LXC Proxmox -> API; si no, WoL por MAC.
function wakeServer(PDO $pdo, array $entry): bool {
	$vmid     = intval($entry['proxmox_vmid']      ?? 0);
	$pveSrvId = intval($entry['proxmox_server_id'] ?? 0);
	if ($vmid && $pveSrvId) {
		$pve = makePVEClient($pdo, $pveSrvId);
		return $pve ? $pve->startGuest($vmid) : false;
	}
	$macs = array_values(array_filter(
		array_map(fn($m) => str_replace([':', '-'], '', trim($m)), explode(',', $entry['mac'] ?? '')),
		fn($m) => strlen($m) === 12
	));
	$ok = false;
	foreach ($macs as $m) { if (sendWOL($m)) $ok = true; }
	return $ok;
}

function makePVEClient(PDO $pdo, int $serverId): ?PVEClient {
	$tok = $pdo->prepare("SELECT * FROM api_tokens WHERE server_id = ?");
	$tok->execute([$serverId]);
	$t = $tok->fetch();
	if (!$t || $t['auth_type'] !== 'pve_token') return null;

	$srv = $pdo->prepare("SELECT ip, port FROM servers WHERE id = ?");
	$srv->execute([$serverId]);
	$s = $srv->fetch();
	if (!$s) return null;

	return new PVEClient($s['ip'], (int)$s['port'], $t['api_user'], $t['token_id'], wlDecrypt($t['token_secret']));
}

// ════════════════════════════════════════════════════════════
// SECTION 0: Pending guard retries
// Re-evaluates servers whose shutdown was blocked by a guard
// and whose next_at has passed. If the guard is still active, schedules the
// next retry. If it clears, executes the shutdown.
// ════════════════════════════════════════════════════════════
$guardRetryRows = $pdo->query(
    "SELECT `key`,`value` FROM settings WHERE `key` LIKE 'srv_%_guard_retry'"
)->fetchAll();

foreach ($guardRetryRows as $row) {
    if (!preg_match('/^srv_(\d+)_guard_retry$/', $row['key'], $m)) continue;
    $srvId  = intval($m[1]);
    $state  = json_decode($row['value'], true);
    if (!is_array($state)) { clearGuardRetry($pdo, $srvId); continue; }

    if (time() < ($state['next_at'] ?? 0)) continue; // not yet time

    $srvStmt = $pdo->prepare("SELECT * FROM servers WHERE id=? LIMIT 1");
    $srvStmt->execute([$srvId]);
    $srv = $srvStmt->fetch();
    if (!$srv) { clearGuardRetry($pdo, $srvId); continue; }

    $hostname = $srv['hostname'];
    $ip       = $srv['ip'];

    $gcfg  = loadGuardConfig($pdo, $srvId);
    $count = intval($state['count'] ?? 1) + 1;

    if ($gcfg) {
        $prms   = loadGuardParams($pdo, $srvId, $ip);
        $reason = runGuardChecks($pdo, $srvId, $ip, $gcfg['checks'], $prms);
    } else {
        // Guard was disabled (or its checks emptied) while a retry was
        // pending — nothing left to wait on, so the originally-scheduled
        // shutdown proceeds immediately instead of being silently dropped.
        $reason = null;
    }

    if ($reason !== null) {
        // Still blocked
        $maxRetry = $gcfg['max_retry'];
        if ($maxRetry > 0 && $count > $maxRetry) {
            logEv($pdo, $srvId, 'warn', "$hostname: guard retry limit reached ($maxRetry) — skipping shutdown. Last reason: $reason");
            clearGuardRetry($pdo, $srvId);
            continue;
        }
        $nextAt = time() + $gcfg['retry_min'] * 60;
        setGuardRetry($pdo, $srvId, array_merge($state, [
            'count'   => $count,
            'next_at' => $nextAt,
            'reason'  => $reason,
        ]));
        logEv($pdo, $srvId, 'info', "$hostname: guard still active (retry $count" . ($maxRetry > 0 ? "/{$maxRetry}" : '') . ") — $reason. Next check in {$gcfg['retry_min']} min");
        continue;
    }

    // Guard cleared (or disabled) — proceed with shutdown. Acquire the lock
    // BEFORE clearing the retry state: if something else (a manual action)
    // currently holds it, re-arm a short retry instead of losing this
    // pending shutdown outright.
    if (!tryAcquireLock($pdo, $srvId, 'schedule')) {
        setGuardRetry($pdo, $srvId, array_merge($state, [
            'count'   => $count,
            'next_at' => time() + 60,
            'reason'  => 'lock held by another action',
        ]));
        logEv($pdo, $srvId, 'info', "$hostname: guard retry shutdown deferred — action in progress, retrying in 1 min");
        continue;
    }
    clearGuardRetry($pdo, $srvId);
    logEv($pdo, $srvId, 'info', "$hostname: guard cleared after retry $count — executing delayed shutdown");
    setPendingAction($pdo, $srvId, 'schedule_shutdown');

    $hvType   = $srv['hypervisor_type'] ?? '';
    $vmid     = intval($srv['proxmox_vmid'] ?? 0);
    $pSrvId   = intval($srv['proxmox_server_id'] ?? 0);
    $isVm     = $vmid > 0 && $pSrvId > 0;

    if ($isVm) {
        $pve   = makePVEClient($pdo, $pSrvId);
        $apiOk = $pve ? $pve->shutdownGuest($vmid) : false;
        $out   = sshShutdown($pdo, $srvId, $ip, $hvType);
        $sshOk = trim($out) === '' || (!str_contains(strtolower($out), 'error') && !str_contains(strtolower($out), 'denied'));
        logEv($pdo, $srvId, ($apiOk || $sshOk) ? 'warn' : 'err', "$hostname: guard retry shutdown " . (($apiOk || $sshOk) ? 'sent' : 'failed'));
        if ($apiOk || $sshOk) pushSchedule($pdo, $hostname, 'shutdown', '(guard-delayed)');
    } else {
        $out = sshShutdown($pdo, $srvId, $ip, $hvType);
        $ok  = trim($out) === '' || (!str_contains(strtolower($out), 'error') && !str_contains(strtolower($out), 'denied'));
        logEv($pdo, $srvId, $ok ? 'warn' : 'err', "$hostname: guard retry shutdown " . ($ok ? 'sent' : 'failed' . (trim($out) ? ' — ' . trim($out) : '')));
        if ($ok) pushSchedule($pdo, $hostname, 'shutdown', '(guard-delayed)');
    }
    releaseLock($pdo, $srvId);
}

// ════════════════════════════════════════════════════════════
// SECTION 1: Server schedules
// ════════════════════════════════════════════════════════════
$schedules = $pdo->query("
	SELECT s.*, sch.boot_time, sch.shutdown_time, sch.method, sch.days_json,
	       sch.active, sch.shutdown_active
	FROM servers s
	INNER JOIN schedules sch ON s.id = sch.server_id
	WHERE (sch.active = 1 OR sch.shutdown_active = 1)
	  AND (sch.boot_time IS NOT NULL OR sch.shutdown_time IS NOT NULL)
")->fetchAll();

if (!empty($schedules)) {
	foreach ($schedules as $srv) {
		$srvId        = $srv['id'];
		$hostname     = $srv['hostname'];
		$ip           = $srv['ip'];
		$mac          = $srv['mac'];
		$method       = $srv['method'] ?? 'Wake on LAN';
		$days         = json_decode($srv['days_json'] ?? '[]', true) ?? [];
		$proxmoxVmid  = intval($srv['proxmox_vmid']      ?? 0);
		$proxmoxSrvId = intval($srv['proxmox_server_id'] ?? 0);
		$isVm         = $proxmoxVmid > 0 && $proxmoxSrvId > 0;

		if (!empty($days) && !in_array($todayKey, $days)) {
			continue;
		}

		$bootTime = $srv['boot_time']     ? substr($srv['boot_time'], 0, 5) : null;
		$shutTime = $srv['shutdown_time'] ? substr($srv['shutdown_time'], 0, 5) : null;
		if ($isVm) {
			$pveCheck = makePVEClient($pdo, $proxmoxSrvId);
			$isOnline = $pveCheck ? ($pveCheck->getGuestStatus($proxmoxVmid) === 'running') : pingHost($ip);
		} else {
			$isOnline = pingHost($ip);
		}

		$bootActive = intval($srv['active'] ?? 0);
		$shutActive = intval($srv['shutdown_active'] ?? 0);

		// Boot dependency — power on dep if offline before booting the target
		if ($bootActive && $bootTime && $nowTime === $bootTime && !$isOnline) {
			$depId = intval($srv['depends_on_server_id'] ?? 0);
			if ($depId) {
				$depStmt = $pdo->prepare("SELECT * FROM servers WHERE id=?");
				$depStmt->execute([$depId]);
				$dep = $depStmt->fetch();
				if ($dep && !pingHost($dep['ip'])) {
					$ok = sendWOL($dep['mac']);
					logEv($pdo, $depId, 'info', ($ok ? "WoL sent to {$dep['hostname']}" : "Error sending WoL to {$dep['hostname']}") . " (required to boot {$hostname})");
				}
			}
		}

		// Boot
		if ($bootActive && $bootTime && $nowTime === $bootTime && $isOnline) {
			logEv($pdo, $srvId, 'info', "$hostname: scheduled boot at $bootTime — already online, skipping WoL");
		}
		if ($bootActive && $bootTime && $nowTime === $bootTime && !$isOnline) {
			if (!tryAcquireLock($pdo, $srvId, 'schedule')) {
				logEv($pdo, $srvId, 'info', "$hostname: scheduled boot skipped — action in progress");
				continue;
			}
			setPendingAction($pdo, $srvId, 'schedule_wol');
			logEv($pdo, $srvId, 'info', "$hostname: scheduled boot at $bootTime via " . ($isVm ? 'Proxmox API' : $method));
			if ($isVm) {
				$pve = makePVEClient($pdo, $proxmoxSrvId);
				if ($pve) {
					$ok  = $pve->startGuest($proxmoxVmid);
					$err = $ok ? '' : ' — ' . ($pve->lastError['body'] ?? 'unknown error');
					logEv($pdo, $srvId, $ok?'ok':'err', $ok ? "$hostname: VM $proxmoxVmid started successfully" : "$hostname: error starting VM $proxmoxVmid$err");
					if ($ok) pushSchedule($pdo, $hostname, 'boot', $bootTime);
				} else {
					logEv($pdo, $srvId, 'err', "$hostname: no Proxmox token configured for host #{$proxmoxSrvId}");
				}
			} elseif ($method === 'Wake on LAN' || $method === 'WOL') {
				$ok = sendWOL($mac);
				logEv($pdo, $srvId, $ok?'ok':'err', $ok ? "$hostname: Wake-on-LAN sent" : "$hostname: error sending Wake-on-LAN");
				if ($ok) pushSchedule($pdo, $hostname, 'boot', $bootTime);
			} elseif ($method === 'SSH') {
				logEv($pdo, $srvId, 'warn', "$hostname: SSH method not available for boot — configure Wake-on-LAN");
			} elseif ($method === 'Proxmox API') {
				logEv($pdo, $srvId, 'warn', "$hostname: Proxmox API selected but VMID or Proxmox server not configured");
			}
			releaseLock($pdo, $srvId);
		}

		// Shutdown — re-check online status because $isOnline may be stale (calculated before boot)
		$isOnlineForShut = $isVm
			? (($pveCheck2 = makePVEClient($pdo, $proxmoxSrvId)) ? ($pveCheck2->getGuestStatus($proxmoxVmid) === 'running') : pingHost($ip))
			: pingHost($ip);
		if ($shutActive && $shutTime && $nowTime === $shutTime && $isOnlineForShut) {
			// ── Shutdown Guard check ───────────────────────────────
			$gcfg = loadGuardConfig($pdo, $srvId);
			if ($gcfg) {
				// Skip if there's already a pending retry for this server
				$existingRetry = getGuardRetry($pdo, $srvId);
				if ($existingRetry) {
					logEv($pdo, $srvId, 'info', "$hostname: shutdown guard retry already pending (count {$existingRetry['count']}) — skipping duplicate trigger");
					continue;
				}
				$guardPrms   = loadGuardParams($pdo, $srvId, $ip);
				$guardReason = runGuardChecks($pdo, $srvId, $ip, $gcfg['checks'], $guardPrms);
				if ($guardReason !== null) {
					$nextAt = time() + $gcfg['retry_min'] * 60;
					setGuardRetry($pdo, $srvId, [
						'count'        => 1,
						'next_at'      => $nextAt,
						'reason'       => $guardReason,
						'triggered_at' => time(),
					]);
					logEv($pdo, $srvId, 'info', "$hostname: shutdown blocked by guard ($guardReason) — will retry in {$gcfg['retry_min']} min" . ($gcfg['max_retry'] > 0 ? " (max {$gcfg['max_retry']} retries)" : ''));
					continue;
				}
			}
			// ── end guard ──────────────────────────────────────────
			if (!tryAcquireLock($pdo, $srvId, 'schedule')) {
				logEv($pdo, $srvId, 'info', "$hostname: scheduled shutdown skipped — action in progress");
				continue;
			}
			setPendingAction($pdo, $srvId, 'schedule_shutdown');
			if ($isVm) {
				// VM on Proxmox: try graceful API shutdown first, then SSH as fallback
				$pve = makePVEClient($pdo, $proxmoxSrvId);
				$apiOk = false;
				if ($pve) {
					$apiOk = $pve->shutdownGuest($proxmoxVmid);
					$err   = $apiOk ? '' : ' — ' . ($pve->lastError['body'] ?? 'unknown error');
					logEv($pdo, $srvId, 'info', $apiOk
						? "$hostname: scheduled shutdown ($shutTime) sent via Proxmox API"
						: "$hostname: scheduled shutdown ($shutTime) — Proxmox API failed$err, trying SSH");
				} else {
					logEv($pdo, $srvId, 'warn', "$hostname: no Proxmox token for host #{$proxmoxSrvId}, using SSH for shutdown");
				}
				// SSH as fallback (needed if guest does not respond to ACPI)
				$out   = sshShutdown($pdo, $srvId, $ip, $srv['hypervisor_type'] ?? '');
				$sshOk = trim($out) === '' || (!str_contains(strtolower($out), 'error') && !str_contains(strtolower($out), 'denied'));
				logEv($pdo, $srvId, $sshOk?'warn':'err', $sshOk
					? "$hostname: shutdown sent via SSH"
					: "$hostname: SSH shutdown error" . (trim($out) ? ' — ' . trim($out) : ''));
				if ($apiOk || $sshOk) pushSchedule($pdo, $hostname, 'shutdown', $shutTime);
			} else {
				// Bare metal: direct SSH with saved credentials
				logEv($pdo, $srvId, 'info', "$hostname: scheduled shutdown at $shutTime via SSH");
				$out = sshShutdown($pdo, $srvId, $ip, $srv['hypervisor_type'] ?? '');
				$ok  = trim($out) === '' || (!str_contains(strtolower($out), 'error') && !str_contains(strtolower($out), 'denied'));
				logEv($pdo, $srvId, $ok?'warn':'err', $ok
					? "$hostname: shutdown sent via SSH"
					: "$hostname: SSH shutdown error" . (trim($out) ? ' — ' . trim($out) : ''));
				if ($ok) pushSchedule($pdo, $hostname, 'shutdown', $shutTime);
			}
			releaseLock($pdo, $srvId);
		}
	}
}

// ════════════════════════════════════════════════════════════
// SECTION 2: Guest schedules (VMs / LXCs via Proxmox API)
// ════════════════════════════════════════════════════════════
$guestScheds = $pdo->query("
	SELECT gs.*, s.hostname AS srv_hostname, s.ip AS srv_ip, s.port AS srv_port, s.hypervisor_type
	FROM guest_schedules gs
	INNER JOIN servers s ON s.id = gs.server_id
	WHERE (gs.boot_active = 1 OR gs.shutdown_active = 1)
	  AND (gs.boot_time IS NOT NULL OR gs.shutdown_time IS NOT NULL)
	ORDER BY gs.server_id, gs.vmid
")->fetchAll();

if (!empty($guestScheds)) {
	$pveClients = [];

	foreach ($guestScheds as $gs) {
		$srvId     = $gs['server_id'];
		$vmid      = (int)$gs['vmid'];
		$vmtype    = $gs['vmtype'];
		$typeLabel = $vmtype === 'lxc' ? 'LXC' : 'VM';
		$labelBase = "{$gs['srv_hostname']} / {$typeLabel} {$vmid}";
		$bootTime  = $gs['boot_time']     ? substr($gs['boot_time'], 0, 5)     : null;
		$shutTime  = $gs['shutdown_time'] ? substr($gs['shutdown_time'], 0, 5) : null;

		if ($gs['hypervisor_type'] !== 'pve') {
			logEv($pdo, $srvId, 'warn', "$labelBase: only Proxmox guests are supported (detected type: {$gs['hypervisor_type']})");
			continue;
		}

		if (!isset($pveClients[$srvId])) {
			$pveClients[$srvId] = makePVEClient($pdo, $srvId);
		}
		$pve = $pveClients[$srvId];

		if (!$pve) {
			logEv($pdo, $srvId, 'err', "$labelBase: no Proxmox token configured — cannot run schedule");
			continue;
		}

		$node      = $pve->getFirstNode();
		$guests    = $pve->getGuests($node);
		$guestInfo = null;
		foreach ($guests as $g) {
			if ((int)($g['vmid'] ?? 0) === $vmid) { $guestInfo = $g; break; }
		}

		if (!$guestInfo) {
			logEv($pdo, $srvId, 'warn', "$labelBase: VMID $vmid not found in Proxmox — check configuration");
			continue;
		}

		$guestName = $guestInfo['name'] ?? '';
		$label     = $guestName ? "{$gs['srv_hostname']} / {$typeLabel} {$vmid} ({$guestName})" : $labelBase;

		$status   = $guestInfo['status'] ?? 'unknown';
		$isOnline = ($status === 'running');

		// Boot
		if ($bootTime && $nowTime === $bootTime && !$isOnline && intval($gs['boot_active'] ?? 0)) {
			logEv($pdo, $srvId, 'info', "$label: scheduled boot at $bootTime");
			$ok  = $pve->startGuest($vmid, $vmtype, $node);
			$err = $ok ? '' : ' — ' . ($pve->lastError['body'] ?? 'unknown error');
			logEv($pdo, $srvId, $ok?'ok':'err', $ok ? "$label: started successfully" : "$label: error starting$err");
			if ($ok) pushSchedule($pdo, $label, 'boot', $bootTime);
		}

		// Shutdown
		if ($shutTime && $nowTime === $shutTime && $isOnline && intval($gs['shutdown_active'] ?? 0)) {
			setPendingAction($pdo, $srvId, 'schedule_shutdown');
			logEv($pdo, $srvId, 'info', "$label: scheduled shutdown at $shutTime");
			$ok  = $pve->shutdownGuest($vmid, $vmtype, $node);
			$err = $ok ? '' : ' — ' . ($pve->lastError['body'] ?? 'unknown error');
			logEv($pdo, $srvId, $ok?'warn':'err', $ok ? "$label: shutdown sent" : "$label: error shutting down$err");
			if ($ok) pushSchedule($pdo, $label, 'shutdown', $shutTime);
		}
	}
}

// ══════════════════════════════════════════════════════════════
// UPS — procesar apagados pendientes por timer
// ══════════════════════════════════════════════════════════════
$upsState     = '';
$onbattSince  = 0;
$pendingHosts = [];
$delaySec     = 0;

try {
    $upsRows = $pdo->query("SELECT `key`,`value` FROM settings WHERE `key` IN ('ups_current_state','ups_onbatt_since','ups_pending_hosts','ups_shutdown_delay_sec')")->fetchAll();
    $upsMap  = array_column($upsRows, 'value', 'key');
    $upsState    = $upsMap['ups_current_state']      ?? '';
    $onbattSince = intval($upsMap['ups_onbatt_since'] ?? 0);
    $delaySec    = intval($upsMap['ups_shutdown_delay_sec'] ?? 0);
    $pendingHosts = json_decode($upsMap['ups_pending_hosts'] ?? '[]', true) ?: [];
} catch (Throwable) {}

if ($upsState === 'onbatt' && $delaySec > 0 && $onbattSince > 0 && count($pendingHosts) > 0) {
    $elapsed = time() - $onbattSince;
    $remaining = $delaySec - $elapsed;
    if ($remaining > 0) {
        logEv($pdo, null, 'info', "UPS timer: on battery — {$remaining}s remaining before shutting down pending hosts");
    } else {
        logEv($pdo, null, 'warn', "UPS timer expired ({$elapsed}s) — shutting down pending hosts");

        // Sort by priority
        usort($pendingHosts, fn($a, $b) => ($a['priority'] ?? 10) <=> ($b['priority'] ?? 10));

        set_time_limit(0); // process may take several minutes waiting for guests

        foreach ($pendingHosts as $ph) {
            $srvRow = $pdo->prepare("SELECT * FROM servers WHERE id=?");
            $srvRow->execute([$ph['id']]);
            $srv = $srvRow->fetch();
            if (!$srv) continue;

            if (!pingHost($srv['ip'])) {
                logEv($pdo, $srv['id'], 'info', "{$srv['hostname']}: already offline, no action");
                continue;
            }

            setPendingAction($pdo, $srv['id'], 'ups_shutdown_timer');

            // PVE host (not a VM): shut down LXC → VMs → host in order
            $isPveHost = ($srv['hypervisor_type'] === 'pve') && !intval($srv['proxmox_vmid'] ?? 0);
            if ($isPveHost) {
                $tok = $pdo->prepare("SELECT * FROM api_tokens WHERE server_id=?");
                $tok->execute([$srv['id']]);
                $t = $tok->fetch();

                if ($t && !empty($t['token_secret'])) {
                    require_once __DIR__ . '/pve.php';
                    $pve = new PVEClient(
                        $srv['ip'], intval($srv['port']),
                        $t['api_user'], $t['token_id'], wlDecrypt($t['token_secret'])
                    );

                    $allGuests = $pve->getGuests();

                    // Separate running LXC containers and VMs
                    $lxcRunning = array_values(array_filter($allGuests,
                        fn($g) => ($g['type'] ?? '') === 'lxc' && ($g['status'] ?? '') === 'running'));
                    $vmRunning  = array_values(array_filter($allGuests,
                        fn($g) => ($g['type'] ?? '') === 'vm'  && ($g['status'] ?? '') === 'running'));

                    // 1. Shut down LXC containers
                    foreach ($lxcRunning as $g) {
                        logEv($pdo, $srv['id'], 'warn',
                            "{$srv['hostname']}: UPS — shutting down LXC {$g['vmid']} ({$g['name']})");
                        $pve->shutdownGuest(intval($g['vmid']), 'lxc', $g['node'] ?? '');
                    }
                    // Wait for LXC containers (max 60s)
                    if (!empty($lxcRunning)) {
                        $deadline = time() + 60;
                        while (time() < $deadline) {
                            sleep(4);
                            $pending = array_filter($lxcRunning,
                                fn($g) => $pve->getGuestStatus(intval($g['vmid'])) !== 'stopped');
                            if (empty($pending)) break;
                        }
                        logEv($pdo, $srv['id'], 'info', "{$srv['hostname']}: LXC containers stopped");
                    }

                    // 2. Shut down VMs (qemu)
                    foreach ($vmRunning as $g) {
                        logEv($pdo, $srv['id'], 'warn',
                            "{$srv['hostname']}: UPS — shutting down VM {$g['vmid']} ({$g['name']})");
                        $pve->shutdownGuest(intval($g['vmid']), 'qemu', $g['node'] ?? '');
                    }
                    // Wait for VMs (max 120s — TrueNAS can take longer)
                    if (!empty($vmRunning)) {
                        $deadline = time() + 120;
                        while (time() < $deadline) {
                            sleep(4);
                            $pending = array_filter($vmRunning,
                                fn($g) => $pve->getGuestStatus(intval($g['vmid'])) !== 'stopped');
                            if (empty($pending)) break;
                        }
                        logEv($pdo, $srv['id'], 'info', "{$srv['hostname']}: VMs stopped");
                    }

                    logEv($pdo, $srv['id'], 'warn',
                        "{$srv['hostname']}: all guests down — sending SSH shutdown to PVE host");
                } else {
                    logEv($pdo, $srv['id'], 'warn',
                        "{$srv['hostname']}: no API token configured — shutting down PVE host directly");
                }
            }

            // SSH shutdown al host (PVE o cualquier otro tipo)
            $out   = sshShutdown($pdo, $srv['id'], $srv['ip'], $srv['hypervisor_type'] ?? '');
            $sshOk = trim($out) === '' || (!str_contains(strtolower($out), 'error') && !str_contains(strtolower($out), 'denied'));
            logEv($pdo, $srv['id'], $sshOk ? 'warn' : 'err',
                $sshOk ? "{$srv['hostname']}: shutdown via SSH (UPS timer)" : "{$srv['hostname']}: SSH error UPS timer — $out");
        }

        // Clear pending hosts — already processed
        $pdo->prepare("INSERT INTO settings (`key`,`value`) VALUES ('ups_pending_hosts','[]') ON CONFLICT(`key`) DO UPDATE SET `value`='[]'")->execute();
    }
}

// ══════════════════════════════════════════════════════════════
// UPS — reintentar WoL para servidores que no volvieron online
// ══════════════════════════════════════════════════════════════
try {
    $wolPendingRaw = getSettingVal($pdo, 'ups_wol_pending', '[]');
    $wolPending    = json_decode($wolPendingRaw, true) ?: [];
} catch (Throwable) { $wolPending = []; }

if (!empty($wolPending)) {
    $now       = time();
    $remaining = [];

    foreach ($wolPending as $entry) {
        $srvId    = intval($entry['id']);
        $hostname = $entry['hostname'] ?? '?';
        $deadline = intval($entry['deadline'] ?? 0);

        if ($now > $deadline) {
            logEv($pdo, $srvId, 'warn', "$hostname: UPS WoL retry timeout — server did not come back online");
            WakeNotify::notifyAll($pdo, [
                'title' => "🔴 $hostname no arrancó tras el corte de luz",
                'body'  => "Se mandó Wake-on-LAN repetidas veces después de que volvió la luz, pero el servidor no respondió. Revisalo a mano.",
                'tag'   => 'ups-wol-timeout-' . $srvId,
                'url'   => './',
            ], 'ups', $srvId);
            continue;
        }

        $srvRow = $pdo->prepare("SELECT ip FROM servers WHERE id=?");
        $srvRow->execute([$srvId]);
        $ip = (string)($srvRow->fetchColumn() ?: '');

        if ($ip && pingHost($ip)) {
            logEv($pdo, $srvId, 'ok', "$hostname: back online after UPS power restored");
            continue; // do not re-queue — already online
        }

        // Server still offline — resend wake (Proxmox API or WoL, see wakeServer())
        $ok = wakeServer($pdo, $entry);
        logEv($pdo, $srvId, $ok ? 'info' : 'err', "$hostname: UPS wake retry — " . ($ok ? 'sent' : 'error'));
        $remaining[] = $entry;
    }

    $pdo->prepare("INSERT INTO settings (`key`,`value`) VALUES ('ups_wol_pending',?) ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`")
        ->execute([json_encode($remaining)]);
}

// ══════════════════════════════════════════════════════════════
// UPS — despertar hosts solo después de que la luz esté estable
// (evita ciclos de wake/apagado si la luz parpadea: ver ups_wake_pending en webhook.php)
// ══════════════════════════════════════════════════════════════
try {
    $wakePendingRaw = getSettingVal($pdo, 'ups_wake_pending', '[]');
    $wakePending    = json_decode($wakePendingRaw, true) ?: [];
} catch (Throwable) { $wakePending = []; }

if (!empty($wakePending) && !empty($wakePending['candidates'])) {
    $stabilizeSec = intval(getSettingVal($pdo, 'ups_wake_stabilize_sec', '120'));
    $since        = intval($wakePending['since'] ?? 0);
    $elapsed      = time() - $since;

    if ($upsState !== 'online') {
        // La luz volvió a cortarse mientras esperábamos — no despertar nada.
        logEv($pdo, null, 'info', 'UPS wake: power cut again before stabilization — wake cancelled');
        $pdo->prepare("INSERT INTO settings (`key`,`value`) VALUES ('ups_wake_pending','[]') ON CONFLICT(`key`) DO UPDATE SET `value`='[]'")->execute();
    } elseif ($elapsed < $stabilizeSec) {
        logEv($pdo, null, 'info', "UPS wake: waiting for stable power — " . ($stabilizeSec - $elapsed) . "s remaining");
    } else {
        $wolRetryList = [];
        foreach ($wakePending['candidates'] as $wc) {
            $srvId    = intval($wc['id']);
            $hostname = $wc['hostname'] ?? '?';

            $srvRow = $pdo->prepare("SELECT ip FROM servers WHERE id=?");
            $srvRow->execute([$srvId]);
            $ip = (string)($srvRow->fetchColumn() ?: '');

            if ($ip && pingHost($ip)) {
                logEv($pdo, $srvId, 'ok', "$hostname: already online — skipping wake");
                continue;
            }

            $ok = wakeServer($pdo, $wc);
            if ($ok) {
                setPendingAction($pdo, $srvId, 'wake');
                $wolRetryList[] = $wc + ['deadline' => time() + 600];
            }
            logEv($pdo, $srvId, $ok ? 'ok' : 'err',
                "$hostname: wake sent after stable power (UPS online)" . ($ok ? '' : ' — error'));
        }

        if (!empty($wolRetryList)) {
            $existingWol = json_decode(getSettingVal($pdo, 'ups_wol_pending', '[]'), true) ?: [];
            $pdo->prepare("INSERT INTO settings (`key`,`value`) VALUES ('ups_wol_pending',?) ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`")
                ->execute([json_encode(array_merge($existingWol, $wolRetryList))]);
        }
        $pdo->prepare("INSERT INTO settings (`key`,`value`) VALUES ('ups_wake_pending','[]') ON CONFLICT(`key`) DO UPDATE SET `value`='[]'")->execute();
    }
}

// ══════════════════════════════════════════════════════════════
// UPS — vigilar hosts que seguían respondiendo cuando volvió la luz
// (el apagado del SO puede seguir en curso aunque el ping todavía conteste;
// no se puede cancelar un apagado ya en curso de forma fiable, así que en
// vez de asumir "está a salvo" lo vigilamos y lo despertamos solo si se cae)
// ══════════════════════════════════════════════════════════════
try {
    $watchRaw = getSettingVal($pdo, 'ups_watch_shutdown', '[]');
    $watch    = json_decode($watchRaw, true) ?: [];
} catch (Throwable) { $watch = []; }

if (!empty($watch)) {
    $now        = time();
    $stillWatch = [];
    $wolRetryList2 = [];

    foreach ($watch as $entry) {
        $srvId    = intval($entry['id']);
        $hostname = $entry['hostname'] ?? '?';
        $deadline = intval($entry['deadline'] ?? 0);

        $srvRow = $pdo->prepare("SELECT ip FROM servers WHERE id=?");
        $srvRow->execute([$srvId]);
        $ip = (string)($srvRow->fetchColumn() ?: '');

        if ($ip && pingHost($ip)) {
            if ($now > $deadline) {
                logEv($pdo, $srvId, 'ok', "$hostname: survived the UPS shutdown that was in progress — stopped watching");
                continue; // se salvó, dejar de vigilar
            }
            $stillWatch[] = $entry; // sigue arriba, seguir vigilando
            continue;
        }

        // Se cayó: el apagado terminó después de que ya había vuelto la luz — despertarlo ya.
        logEv($pdo, $srvId, 'warn', "$hostname: finished shutting down after power was already back — waking automatically");
        $ok = wakeServer($pdo, $entry);
        if ($ok) {
            setPendingAction($pdo, $srvId, 'wake');
            $wolRetryList2[] = $entry + ['deadline' => time() + 600];
        }
        logEv($pdo, $srvId, $ok ? 'ok' : 'err', "$hostname: auto wake — " . ($ok ? 'sent' : 'error'));
    }

    if (!empty($wolRetryList2)) {
        $existingWol = json_decode(getSettingVal($pdo, 'ups_wol_pending', '[]'), true) ?: [];
        $pdo->prepare("INSERT INTO settings (`key`,`value`) VALUES ('ups_wol_pending',?) ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`")
            ->execute([json_encode(array_merge($existingWol, $wolRetryList2))]);
    }
    $pdo->prepare("INSERT INTO settings (`key`,`value`) VALUES ('ups_watch_shutdown',?) ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`")
        ->execute([json_encode($stillWatch)]);
}

?>
