<?php
// Shutdown Guard — checks whether a server is in use before allowing scheduled shutdown.
// Called from schedule-runner.php. Returns null if all checks pass (shutdown allowed),
// or a human-readable reason string if any check detects activity.

require_once __DIR__ . '/config.php';

/**
 * Run all configured guard checks for a server.
 *
 * @param PDO    $pdo
 * @param int    $srvId  server ID
 * @param string $ip     server IP (used for SSH-based checks)
 * @param array  $checks array of check names: 'ssh','smb','jellyfin','qbit','truenas','pbs'
 * @param array  $prms   guard-specific service params (jf_host, jf_port, jf_token, qb_host, qb_port)
 * @return string|null  null = clear (proceed with shutdown); string = reason (blocked)
 */
function runGuardChecks(PDO $pdo, int $srvId, string $ip, array $checks, array $prms = []): ?string {
    foreach ($checks as $check) {
        $reason = null;
        switch ($check) {
            case 'ssh':
                $reason = guardCheckSSH($pdo, $srvId, $ip);
                break;
            case 'smb':
                $reason = guardCheckSMB($pdo, $srvId, $ip);
                break;
            case 'jellyfin':
                $reason = guardCheckJellyfin([
                    'host'  => $prms['jf_host']  ?? $ip,
                    'port'  => $prms['jf_port']  ?? 8096,
                    'token' => $prms['jf_token'] ?? '',
                ]);
                break;
            case 'qbit':
                $reason = guardCheckQbit([
                    'host' => $prms['qb_host'] ?? $ip,
                    'port' => $prms['qb_port'] ?? 8080,
                ]);
                break;
            case 'truenas':
                $reason = guardCheckTrueNAS($pdo, $srvId);
                break;
            case 'pbs':
                $reason = guardCheckPBS($pdo, $srvId, $ip);
                break;
        }
        if ($reason !== null) return $reason;
    }
    return null;
}

// ── SSH: check for logged-in users via `who` ─────────────────

function guardCheckSSH(PDO $pdo, int $srvId, string $ip): ?string {
    $out = guardSSHExec($pdo, $srvId, $ip, 'who | grep -v "^$" | wc -l');
    $n = intval(trim($out));
    if ($n > 0) return "SSH: $n active session(s)";
    return null;
}

// ── SMB: check for active connections via smbstatus ──────────

function guardCheckSMB(PDO $pdo, int $srvId, string $ip): ?string {
    // -b = brief, count lines with a connection entry (skip header/blank)
    $out = guardSSHExec($pdo, $srvId, $ip, 'smbstatus -b 2>/dev/null | grep -c "^[0-9]" || echo 0');
    $n = intval(trim($out));
    if ($n > 0) return "SMB: $n active connection(s)";
    return null;
}

// ── Jellyfin: check for active playback sessions ─────────────

function guardCheckJellyfin(array $prms): ?string {
    $host  = trim($prms['host'] ?? 'localhost');
    $port  = intval($prms['port'] ?? 8096) ?: 8096;
    $token = trim($prms['token'] ?? '');

    $url = "http://{$host}:{$port}/Sessions?ActiveWithinSeconds=60";
    $ctx = stream_context_create(['http' => [
        'timeout' => 5,
        'header'  => "Authorization: MediaBrowser Token=\"{$token}\"\r\n",
        'ignore_errors' => true,
    ]]);
    $body = @file_get_contents($url, false, $ctx);
    if ($body === false) return null; // can't reach Jellyfin — don't block
    $sessions = json_decode($body, true);
    if (!is_array($sessions)) return null;
    // Count sessions with an active NowPlayingItem
    $playing = array_filter($sessions, fn($s) => !empty($s['NowPlayingItem']));
    $n = count($playing);
    if ($n > 0) return "Jellyfin: $n active stream(s)";
    return null;
}

// ── qBittorrent: check for active downloads/uploads ──────────

function guardCheckQbit(array $prms): ?string {
    $host = trim($prms['host'] ?? 'localhost');
    $port = intval($prms['port'] ?? 8080) ?: 8080;

    $url = "http://{$host}:{$port}/api/v2/transfer/info";
    $ctx = stream_context_create(['http' => ['timeout' => 5, 'ignore_errors' => true]]);
    $body = @file_get_contents($url, false, $ctx);
    if ($body === false) return null;
    $info = json_decode($body, true);
    if (!is_array($info)) return null;
    $dlSpeed = intval($info['dl_info_speed'] ?? 0);
    $ulSpeed = intval($info['up_info_speed'] ?? 0);
    // >10 KB/s threshold
    if ($dlSpeed > 10240) return 'qBittorrent: downloading (' . round($dlSpeed / 1024) . ' KB/s)';
    if ($ulSpeed > 10240) return 'qBittorrent: uploading (' . round($ulSpeed / 1024) . ' KB/s)';
    return null;
}

// ── TrueNAS: check for active tasks/replication via WS API ───

function guardCheckTrueNAS(PDO $pdo, int $srvId): ?string {
    $tokRow = $pdo->prepare("SELECT * FROM api_tokens WHERE server_id=? LIMIT 1");
    $tokRow->execute([$srvId]);
    $tok = $tokRow->fetch();
    if (!$tok) return null;

    $srvRow = $pdo->prepare("SELECT ip, port FROM servers WHERE id=? LIMIT 1");
    $srvRow->execute([$srvId]);
    $srv = $srvRow->fetch();
    if (!$srv) return null;

    $apiKey = wlDecrypt($tok['token_secret'] ?? '');
    if (!$apiKey) return null;

    // truenas.php already required by guards.php caller (schedule-runner requires it)
    try {
        $tn = new TrueNASWS($srv['ip'], intval($srv['port'] ?: 443), $apiKey, 5);
        if (!$tn->isConnected()) return null; // can't reach — don't block

        // Check running replication tasks
        $repl = $tn->rpc('replication.query', [[['state.state', '=', 'RUNNING']]]);
        if (is_array($repl) && count($repl) > 0) {
            $tn->close();
            return 'TrueNAS: ' . count($repl) . ' replication task(s) running';
        }
        // Check running cloud sync tasks
        $cloud = $tn->rpc('cloudsync.query', [[['state.state', '=', 'RUNNING']]]);
        $tn->close();
        if (is_array($cloud) && count($cloud) > 0) {
            return 'TrueNAS: ' . count($cloud) . ' cloud sync task(s) running';
        }
    } catch (Throwable $e) {
        return null; // don't block on error
    }
    return null;
}

// ── PBS: check for active backup/sync tasks via API ──────────

function guardCheckPBS(PDO $pdo, int $srvId, string $ip): ?string {
    $srvRow = $pdo->prepare("SELECT ip, port, hypervisor_type FROM servers WHERE id=? LIMIT 1");
    $srvRow->execute([$srvId]);
    $srv = $srvRow->fetch();
    if (!$srv) return null;

    $type = $srv['hypervisor_type'] ?? '';
    $port = intval($srv['port'] ?: ($type === 'pbs' ? 8007 : 8006));
    $host = $srv['ip'];

    $tokRow = $pdo->prepare("SELECT * FROM api_tokens WHERE server_id=? LIMIT 1");
    $tokRow->execute([$srvId]);
    $tok = $tokRow->fetch();
    if (!$tok) return null;

    $apiUser = trim($tok['api_user']    ?? '');
    $tokenId = trim($tok['token_id']    ?? '');
    $secret  = wlDecrypt($tok['token_secret'] ?? '');
    if (!$apiUser || !$tokenId || !$secret) return null;

    try {
        if ($type === 'pbs') {
            // PBS API: PBSAPIToken header
            $authHdr = "Authorization: PBSAPIToken={$apiUser}!{$tokenId}:{$secret}";
            $url     = "https://{$host}:{$port}/api2/json/nodes/localhost/tasks?limit=100";
            $ctx     = stream_context_create([
                'http' => ['timeout' => 5, 'header' => $authHdr . "\r\n", 'ignore_errors' => true],
                'ssl'  => ['verify_peer' => false, 'verify_peer_name' => false],
            ]);
            $body    = @file_get_contents($url, false, $ctx);
            if ($body === false) return null;
            $resp    = json_decode($body, true);
            $tasks   = $resp['data'] ?? [];
            if (!is_array($tasks)) return null;
            $running = array_filter($tasks, fn($t) => ($t['status'] ?? '') === 'running');
            $n = count($running);
            if ($n > 0) return "PBS: $n active task(s) running";

        } elseif ($type === 'pve') {
            // PVE API: check running vzdump jobs on this node
            $authHdr  = "Authorization: PVEAPIToken={$apiUser}!{$tokenId}={$secret}";
            // Node name from the first node in the cluster (may differ from hostname)
            $nodesUrl = "https://{$host}:{$port}/api2/json/nodes";
            $ctx      = stream_context_create([
                'http' => ['timeout' => 5, 'header' => $authHdr . "\r\n", 'ignore_errors' => true],
                'ssl'  => ['verify_peer' => false, 'verify_peer_name' => false],
            ]);
            $nodesRaw = @file_get_contents($nodesUrl, false, $ctx);
            $nodesResp = $nodesRaw ? json_decode($nodesRaw, true) : null;
            $node = $nodesResp['data'][0]['node'] ?? 'pve';

            $url  = "https://{$host}:{$port}/api2/json/nodes/{$node}/tasks?type=vzdump&running=1&limit=50";
            $body = @file_get_contents($url, false, $ctx);
            if ($body === false) return null;
            $resp  = json_decode($body, true);
            $tasks = $resp['data'] ?? [];
            if (!is_array($tasks)) return null;
            $n = count(array_filter($tasks, fn($t) => ($t['status'] ?? '') === 'running'));
            if ($n > 0) return "PVE: $n vzdump backup(s) running";
        }
    } catch (Throwable $e) {
        return null; // don't block on error
    }
    return null;
}

// ── SSH helper shared by ssh/smb checks ──────────────────────

function guardSSHExec(PDO $pdo, int $srvId, string $ip, string $cmd): string {
    // Load SSH creds for this server
    $st = $pdo->prepare("SELECT `key`,`value` FROM settings WHERE `key` IN (?,?,?)");
    $st->execute(["srv_{$srvId}_ssh_user", "srv_{$srvId}_ssh_pass", "srv_{$srvId}_ssh_port"]);
    $cfg = array_column($st->fetchAll(), 'value', 'key');

    $sshUser = wlDecrypt($cfg["srv_{$srvId}_ssh_user"] ?? '') ?: 'root';
    $sshPass = wlDecrypt($cfg["srv_{$srvId}_ssh_pass"] ?? '');
    $sshPort = intval($cfg["srv_{$srvId}_ssh_port"] ?? 22) ?: 22;

    $portArg = $sshPort !== 22 ? " -p {$sshPort}" : '';
    $keyArg  = file_exists('/var/www/.ssh/id_ed25519') ? ' -i /var/www/.ssh/id_ed25519' : '';
    $opts    = "-o StrictHostKeyChecking=no -o ConnectTimeout=4 -o BatchMode=yes{$keyArg}{$portArg}";
    $target  = escapeshellarg("{$sshUser}@{$ip}");
    $cmdArg  = escapeshellarg($cmd);

    if ($sshPass) {
        $sshpassBin = trim((string)shell_exec('which sshpass 2>/dev/null'));
        if (!$sshpassBin) return '';
        $opts = str_replace('-o BatchMode=yes', '-o BatchMode=no', $opts);
        $full = "$sshpassBin -p " . escapeshellarg($sshPass) . " ssh {$opts} {$target} {$cmdArg} 2>/dev/null";
    } else {
        $full = "ssh {$opts} {$target} {$cmdArg} 2>/dev/null";
    }

    return trim((string)shell_exec($full));
}

// ── Guard state helpers ───────────────────────────────────────

function getGuardRetry(PDO $pdo, int $srvId): ?array {
    $st = $pdo->prepare("SELECT `value` FROM settings WHERE `key`=?");
    $st->execute(["srv_{$srvId}_guard_retry"]);
    $v = $st->fetchColumn();
    if (!$v) return null;
    $d = json_decode($v, true);
    return is_array($d) ? $d : null;
}

function setGuardRetry(PDO $pdo, int $srvId, array $state): void {
    $pdo->prepare("INSERT INTO settings (`key`,`value`) VALUES (?,?) ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`")
        ->execute(["srv_{$srvId}_guard_retry", json_encode($state)]);
}

function clearGuardRetry(PDO $pdo, int $srvId): void {
    $pdo->prepare("DELETE FROM settings WHERE `key`=?")->execute(["srv_{$srvId}_guard_retry"]);
}

function loadGuardConfig(PDO $pdo, int $srvId): ?array {
    $enabled = getGuardSettingVal($pdo, "srv_{$srvId}_guard_enabled");
    if ($enabled !== '1') return null;

    $checksRaw = getGuardSettingVal($pdo, "srv_{$srvId}_guard_checks");
    $checks = $checksRaw ? json_decode($checksRaw, true) : [];
    if (!is_array($checks) || empty($checks)) return null;

    $retryMin = max(1, intval(getGuardSettingVal($pdo, "srv_{$srvId}_guard_retry_min") ?: '15'));
    $maxRetry = intval(getGuardSettingVal($pdo, "srv_{$srvId}_guard_max") ?: '0');

    return [
        'checks'    => $checks,
        'retry_min' => $retryMin,
        'max_retry' => $maxRetry,
    ];
}

function loadGuardParams(PDO $pdo, int $srvId, string $serverIp): array {
    $st = $pdo->prepare("SELECT detector_params_json FROM idle_config WHERE server_id=? LIMIT 1");
    $st->execute([$srvId]);
    $raw = $st->fetchColumn();
    $p   = $raw ? (json_decode($raw, true) ?? []) : [];

    return [
        'jf_host'  => ($p['jellyfin']['host']  ?? '') ?: $serverIp,
        'jf_port'  => intval($p['jellyfin']['port']  ?? 8096) ?: 8096,
        'jf_token' => $p['jellyfin']['token'] ?? '',
        'qb_host'  => ($p['qbit']['host']  ?? '') ?: $serverIp,
        'qb_port'  => intval($p['qbit']['port']  ?? 8080) ?: 8080,
    ];
}

function getGuardSettingVal(PDO $pdo, string $key): string {
    $st = $pdo->prepare("SELECT `value` FROM settings WHERE `key`=?");
    $st->execute([$key]);
    $v = $st->fetchColumn();
    return $v !== false ? (string)$v : '';
}
