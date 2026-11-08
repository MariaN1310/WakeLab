#!/usr/bin/env php
<?php
// Regenera smb.conf y los archivos de cada share de Wake-on-SMB a partir de
// la DB, y le avisa a Samba que recargue. Se corre al boot del container
// (docker-entrypoint.sh) y cada vez que se crea/edita/borra/(des)habilita un
// share desde el dashboard (php/api.php).
//
// No toca nada si Wake-on-SMB no tiene ningún share habilitado — en ese caso
// smb.conf queda con el [global] pero sin ningún share, y smbd simplemente
// no expone nada.

$projectRoot = __DIR__;
require $projectRoot . '/db.php';

const SMB_CONF_PATH  = '/etc/samba/smb.conf';
const SMB_SHARES_DIR = '/var/www/data/smb';

function smbBatScript(string $ip, string $share, string $hostname, int $timeoutSec): string {
	$maxTries = max(1, (int)round($timeoutSec / 3));
	return "@echo off\r\n"
		. "title WakeLab - Despertando {$hostname}\r\n"
		. "echo Despertando {$hostname}...\r\n"
		. "echo No cierres esta ventana. Se va a abrir solo cuando el servidor conteste.\r\n"
		. "echo.\r\n"
		. "set /a intentos=0\r\n"
		. "set /a maximo={$maxTries}\r\n"
		. ":loop\r\n"
		. "set /a intentos+=1\r\n"
		. "ping -n 1 -w 1000 {$ip} | find \"TTL=\" >nul\r\n"
		. "if not errorlevel 1 goto despierto\r\n"
		. "if %intentos% GEQ %maximo% goto timeout\r\n"
		. "timeout /t 3 >nul\r\n"
		. "goto loop\r\n"
		. ":despierto\r\n"
		. "start \"\" \"\\\\{$ip}\\{$share}\"\r\n"
		. "exit\r\n"
		. ":timeout\r\n"
		. "echo.\r\n"
		. "echo El servidor no contesto a tiempo. Intenta de nuevo mas tarde.\r\n"
		. "pause\r\n"
		. "exit\r\n";
}

function smbCommandScript(string $ip, string $share, string $hostname, int $timeoutSec): string {
	$maxTries = max(1, (int)round($timeoutSec / 3));
	return "#!/bin/bash\n"
		. "echo \"Despertando {$hostname}...\"\n"
		. "echo \"No cierres esta ventana. Se va a abrir solo cuando el servidor conteste.\"\n"
		. "intentos=0\n"
		. "while true; do\n"
		. "  if ping -c 1 -t 1 {$ip} >/dev/null 2>&1; then\n"
		. "    open \"smb://{$ip}/{$share}\"\n"
		. "    exit 0\n"
		. "  fi\n"
		. "  intentos=\$((intentos+1))\n"
		. "  if [ \$intentos -ge {$maxTries} ]; then\n"
		. "    echo \"El servidor no contesto a tiempo. Intenta de nuevo mas tarde.\"\n"
		. "    read -p \"Presiona Enter para salir...\"\n"
		. "    exit 1\n"
		. "  fi\n"
		. "  sleep 3\n"
		. "done\n";
}

function smbShScript(string $ip, string $share, string $hostname, int $timeoutSec): string {
	$maxTries = max(1, (int)round($timeoutSec / 3));
	return "#!/bin/bash\n"
		. "echo \"Despertando {$hostname}...\"\n"
		. "echo \"No cierres esta ventana. Se va a abrir solo cuando el servidor conteste.\"\n"
		. "intentos=0\n"
		. "while true; do\n"
		. "  if ping -c 1 -W 1 {$ip} >/dev/null 2>&1; then\n"
		. "    xdg-open \"smb://{$ip}/{$share}\" 2>/dev/null || gio open \"smb://{$ip}/{$share}\" 2>/dev/null\n"
		. "    exit 0\n"
		. "  fi\n"
		. "  intentos=\$((intentos+1))\n"
		. "  if [ \$intentos -ge {$maxTries} ]; then\n"
		. "    echo \"El servidor no contesto a tiempo. Intenta de nuevo mas tarde.\"\n"
		. "    read -p \"Presiona Enter para salir...\"\n"
		. "    exit 1\n"
		. "  fi\n"
		. "  sleep 3\n"
		. "done\n";
}

$stmt = $pdo->query(
	"SELECT ss.*, s.ip AS srv_ip, s.hostname AS srv_hostname
	 FROM smb_shares ss JOIN servers s ON s.id = ss.server_id
	 WHERE ss.enabled = 1"
);
$shares = $stmt->fetchAll();

$conf = "[global]\n"
	. "   workgroup = WORKGROUP\n"
	. "   server string = WakeLab\n"
	. "   security = user\n"
	. "   map to guest = Bad User\n"
	. "   guest account = www-data\n"
	. "   server min protocol = SMB2\n"
	. "   server smb encrypt = off\n"
	. "   log level = 1\n"
	. "   log file = /var/log/samba/log.%m\n"
	. "   load printers = no\n"
	. "   printcap name = /dev/null\n"
	. "   disable spoolss = yes\n\n";

@mkdir(SMB_SHARES_DIR, 0755, true);

// Limpiar carpetas de shares que ya no están habilitados (borrados o destildados)
$activeNames = array_map(fn($s) => $s['share_name'], $shares);
foreach (glob(SMB_SHARES_DIR . '/*', GLOB_ONLYDIR) ?: [] as $existingDir) {
	if (!in_array(basename($existingDir), $activeNames, true)) {
		foreach (glob("$existingDir/*") ?: [] as $f) { if (is_file($f)) @unlink($f); }
		@rmdir($existingDir);
	}
}

foreach ($shares as $sh) {
	$name = (string)$sh['share_name'];
	// Nombre de stanza de Samba — nada de espacios ni caracteres raros
	if (!preg_match('/^[A-Za-z0-9_.-]{1,64}$/', $name)) continue;

	$ip       = (string)$sh['srv_ip'];
	$hostname = (string)$sh['srv_hostname'];
	$timeout  = (int)$sh['boot_timeout_sec'];
	$dir      = SMB_SHARES_DIR . '/' . $name;

	@mkdir($dir, 0755, true);
	// Limpiar archivos previos (por si se destildó algún sistema operativo)
	foreach (glob($dir . '/*') ?: [] as $f) {
		if (is_file($f)) @unlink($f);
	}

	if ((int)$sh['os_windows']) {
		file_put_contents("{$dir}/Abrir-{$name}.bat", smbBatScript($ip, $name, $hostname, $timeout));
	}
	if ((int)$sh['os_mac']) {
		$f = "{$dir}/Abrir-{$name}.command";
		file_put_contents($f, smbCommandScript($ip, $name, $hostname, $timeout));
		@chmod($f, 0755);
	}
	if ((int)$sh['os_linux']) {
		$f = "{$dir}/Abrir-{$name}.sh";
		file_put_contents($f, smbShScript($ip, $name, $hostname, $timeout));
		@chmod($f, 0755);
	}

	$conf .= "[{$name}]\n"
		. "   path = {$dir}\n"
		. "   guest ok = yes\n"
		. "   guest only = yes\n"
		. "   read only = yes\n"
		. "   browseable = yes\n"
		. "   root preexec = /usr/local/bin/wakelab-runner.sh /var/www/html/php/smb-preexec.php " . (int)$sh['server_id'] . "\n"
		. "   dfree command = /usr/local/bin/wakelab-runner.sh /var/www/html/php/smb-dfree.php " . (int)$sh['id'] . "\n\n";
}

file_put_contents(SMB_CONF_PATH, $conf);
@chown(SMB_SHARES_DIR, 'www-data');
@exec('chown -R www-data:www-data ' . escapeshellarg(SMB_SHARES_DIR) . ' 2>&1');

// smbd puede no estar corriendo todavía la primera vez (boot) — no es un error.
// "sudo -n" funciona tanto si nos llaman como root (boot) como si nos llaman
// como www-data (desde api.php) — ver /etc/sudoers.d/wakelab-smb.
@exec('sudo -n smbcontrol smbd reload-config 2>&1');

echo "smb-sync: " . count($shares) . " share(s) activo(s)\n";
