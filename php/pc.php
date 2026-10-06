<?php
class PCClient extends HypClient {
    private string $osType;   // 'linux' | 'windows'
    private string $sshUser;
    private string $sshPass;  // '' = use SSH key from www-data

    public function __construct(string $host, int $port, string $osType, string $sshUser, string $sshPass) {
        parent::__construct($host, $port ?: 22);
        $this->osType  = $osType;
        $this->sshUser = $sshUser ?: ($osType === 'windows' ? 'Administrator' : 'root');
        $this->sshPass = $sshPass;
    }

    // ── Required abstract methods ────────────────────────────────

    public function getNodes(): ?array {
        return [['node' => $this->host]];
    }

    public function getGuests(string $node = ''): array { return []; }

    // ── Metrics via SSH ──────────────────────────────────────────

    public function getNodeStats(string $node = ''): ?array {
        $out = $this->sshExec($this->metricsCmd());
        if ($out === '') return null;

        // Parse KEY=value from output
        preg_match_all('/(\w+)=([\d.]+)/', $out, $m);
        if (empty($m[1])) return null;
        $metrics = array_combine($m[1], $m[2]);

        $memTotal = (float)($metrics['MEM_TOTAL'] ?? 0);
        $memUsed  = (float)($metrics['MEM_USED']  ?? 0);

        return [
            'node'       => $this->host,
            'cpu'        => round((float)($metrics['CPU'] ?? 0), 1),
            'mem'        => $memTotal > 0 ? round($memUsed  / 1073741824, 2) : null,
            'mem_total'  => $memTotal > 0 ? round($memTotal / 1073741824, 2) : null,
            'uptime'     => (int)($metrics['UPTIME'] ?? 0),
            'disk'       => isset($metrics['DISK_USED'])  ? round((float)$metrics['DISK_USED']  / 1073741824, 2) : null,
            'disk_total' => isset($metrics['DISK_TOTAL']) ? round((float)$metrics['DISK_TOTAL'] / 1073741824, 2) : null,
        ];
    }

    private function metricsCmd(): string {
        if ($this->osType === 'windows') {
            // PowerShell via SSH — CIM for CPU/RAM/Disk C:
            return '$c=[math]::Round((Get-CimInstance Win32_Processor|Measure-Object LoadPercentage -Average).Average,1);'
                 . '$o=Get-CimInstance Win32_OperatingSystem;'
                 . '$mt=$o.TotalVisibleMemorySize*1024;'
                 . '$mu=($o.TotalVisibleMemorySize-$o.FreePhysicalMemory)*1024;'
                 . '$up=[int]((Get-Date)-$o.LastBootUpTime).TotalSeconds;'
                 . '$d=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID=\'C:\'";'
                 . 'Write-Output "CPU=$c MEM_TOTAL=$mt MEM_USED=$mu UPTIME=$up DISK_TOTAL=$($d.Size) DISK_USED=$($d.Size-$d.FreeSpace)"';
        }
        // Linux: /proc + vmstat + df /
        return 'CPU=$(vmstat 1 1 2>/dev/null|awk \'NR==4{printf "%.1f",100-$15}\');'
             . 'MT=$(awk \'/MemTotal/{print $2*1024}\' /proc/meminfo);'
             . 'MA=$(awk \'/MemAvailable/{print $2*1024}\' /proc/meminfo);'
             . 'UP=$(awk \'{print int($1)}\' /proc/uptime);'
             . 'DT=$(df -B1 / 2>/dev/null|awk \'NR==2{print $2}\');'
             . 'DU=$(df -B1 / 2>/dev/null|awk \'NR==2{print $3}\');'
             . 'echo "CPU=$CPU MEM_TOTAL=$MT MEM_USED=$((MT-MA)) UPTIME=$UP DISK_TOTAL=$DT DISK_USED=$DU"';
    }

    // ── Connection test ───────────────────────────────────────────

    public function testConnection(): array {
        $steps = [];

        $alive = $this->ping();
        $steps[] = ['step' => "TCP :22 (SSH)", 'ok' => $alive,
                    'detail' => $alive ? 'SSH port reachable' : 'Not responding on port 22'];
        if (!$alive) return $steps;

        if (!$this->sshUser) {
            $steps[] = ['step' => 'SSH user', 'ok' => false, 'detail' => 'SSH user not configured'];
            return $steps;
        }

        $echoOut = $this->sshExec('echo WAKELAB_OK', true);
        $sshOk   = str_contains($echoOut, 'WAKELAB_OK');
        if (!$sshOk) {
            $errLine = preg_replace('/\s+/', ' ', strip_tags($echoOut));
            if ($this->sshPass) {
                $detail = "Incorrect password — {$errLine}";
            } elseif ($this->osType === 'windows') {
                $pubkey = trim((string)@file_get_contents('/var/www/.ssh/id_ed25519.pub'));
                $detail = "Public key not authorized on Windows. Add in PowerShell (admin):\n"
                        . "Add-Content 'C:\\ProgramData\\ssh\\administrators_authorized_keys' \"{$pubkey}\"\n"
                        . "(for non-admin users use: C:\\Users\\{$this->sshUser}\\.ssh\\authorized_keys)\n"
                        . "SSH error: {$errLine}";
            } else {
                $pubkey = trim((string)@file_get_contents('/var/www/.ssh/id_ed25519.pub'));
                $detail = "Public key not authorized. Add it on the host:\n"
                        . "echo '{$pubkey}' >> ~/.ssh/authorized_keys\n"
                        . "SSH error: {$errLine}";
            }
        } else {
            $detail = "Connected as {$this->sshUser}" . ($this->sshPass ? ' (password)' : ' (SSH key)');
        }
        $steps[] = ['step' => 'SSH auth', 'ok' => $sshOk, 'detail' => $detail];
        if (!$sshOk) return $steps;

        $metrics = $this->getNodeStats();
        $steps[] = ['step' => 'SSH metrics', 'ok' => $metrics !== null,
                    'detail' => $metrics
                        ? "CPU {$metrics['cpu']}% · RAM {$metrics['mem']}GB/{$metrics['mem_total']}GB"
                        : 'Could not retrieve metrics — check available commands'];

        return $steps;
    }

    // ── SSH helper ───────────────────────────────────────────────

    public function sshExec(string $cmd, bool $captureStderr = false): string {
        if (!trim((string)shell_exec('which ssh 2>/dev/null'))) return '';

        $usePass = ($this->sshPass !== '');
        if ($usePass && !trim((string)shell_exec('which sshpass 2>/dev/null'))) return '';

        $portOpt   = ($this->port !== 22) ? "-p {$this->port}" : '';
        $batchMode = $usePass ? 'no' : 'yes';
        $keyArg    = (!$usePass && file_exists('/var/www/.ssh/id_ed25519')) ? ' -i /var/www/.ssh/id_ed25519' : '';
        $sshOpts   = "-o StrictHostKeyChecking=no -o ConnectTimeout=4 -o BatchMode={$batchMode}{$keyArg} {$portOpt}";
        $target    = escapeshellarg("{$this->sshUser}@{$this->host}");
        $prefix    = $usePass ? 'sshpass -p ' . escapeshellarg($this->sshPass) . ' ' : '';

        $stderrRedir = $captureStderr ? '2>&1' : '2>/dev/null';
        if ($this->osType === 'windows') {
            // -EncodedCommand avoids all shell quoting issues with Windows OpenSSH (cmd.exe default shell)
            // UTF-8 → UTF-16LE manually (PS scripts are ASCII-range, each char becomes char + \0)
            $utf16le = function_exists('mb_convert_encoding')
                ? mb_convert_encoding($cmd, 'UTF-16LE', 'UTF-8')
                : (function_exists('iconv') ? iconv('UTF-8', 'UTF-16LE', $cmd) : implode('', array_map(fn($c) => $c . "\0", str_split($cmd))));
            $encoded = base64_encode($utf16le);
            $fullCmd = 'powershell -NoProfile -NonInteractive -EncodedCommand ' . $encoded;
            $out = (string)shell_exec("{$prefix}ssh {$sshOpts} {$target} {$fullCmd} {$stderrRedir}");
        } else {
            $out = (string)shell_exec("{$prefix}ssh {$sshOpts} {$target} " . escapeshellarg($cmd) . " {$stderrRedir}");
        }
        return trim($out);
    }
}
