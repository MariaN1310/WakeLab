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

// Lock — este script se dispara desde varios lugares a la vez (polling del
// dashboard, cada conexión SMB que detecta el server ya prendido, altas/
// bajas manuales de shares) y dos corridas pisándose podrían, por ejemplo,
// las dos detectar "cambió de modo" y disparar close-share duplicado, o
// escribir smb.conf a medio terminar si se superponen. Mismo patrón de lock
// que ya usa php/schedule-runner.php.
$_smbSyncLock = fopen(sys_get_temp_dir() . '/wakelab-smb-sync.lock', 'c');
if (!$_smbSyncLock || !flock($_smbSyncLock, LOCK_EX | LOCK_NB)) {
	echo "smb-sync: ya hay una corrida en curso, salgo\n";
	exit(0);
}

$projectRoot = __DIR__;
require $projectRoot . '/db.php';

const SMB_CONF_PATH  = '/etc/samba/smb.conf';
const SMB_FIXED_USER = 'wakelab';

// Windows 11 24H2+ exige firmar (sign) toda sesión SMB saliente — y una sesión
// de invitado real no tiene clave de sesión, así que no se puede firmar. Eso
// hace que Windows corte la conexión apenas Samba mapea a guest, aun con
// "guest ok = yes" y con el acceso de invitado "inseguro" habilitado del lado
// del cliente (lo confirma la propia documentación de Microsoft). La solución:
// un usuario Samba fijo, con contraseña generada una sola vez y guardada en
// settings — no protege nada sensible (el share solo tiene scripts de
// lanzamiento), es solo para que la sesión deje de ser anónima y así sí se
// pueda firmar. El guest sigue funcionando igual para Mac/Linux/Windows viejo,
// que no tienen este problema.
function smbSetting(PDO $pdo, string $key, string $default = ''): string {
	$stmt = $pdo->prepare("SELECT `value` FROM settings WHERE `key`=? LIMIT 1");
	$stmt->execute([$key]);
	$v = $stmt->fetchColumn();
	return $v !== false ? $v : $default;
}

// Si el modo de un share cambió desde la última corrida (carpeta↔redirect),
// hay que cortarle a Samba la conexión vieja de ESE share puntual — si no,
// un cliente que ya la tenía abierta (ej. una unidad de red mapeada) se queda
// con el estado de antes del cambio y Windows tira errores raros de
// red/nombre de dispositivo hasta que alguien la reconecta a mano. Cortando
// acá, el cliente se ve forzado a reconectar fresco solo.
function smbCloseShareIfModeChanged(PDO $pdo, int $shareId, string $shareName, string $newMode): void {
	$key  = "smb_mode_{$shareId}";
	$prev = smbSetting($pdo, $key, '');
	if ($prev !== '' && $prev !== $newMode) {
		exec('sudo -n smbcontrol smbd close-share ' . escapeshellarg($shareName) . ' 2>&1');
	}
	$pdo->prepare(
		"INSERT INTO settings (`key`,`value`) VALUES (?,?)
		 ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`"
	)->execute([$key, $newMode]);
}

function ensureSmbFixedUser(PDO $pdo): string {
	$pass = smbSetting($pdo, 'smb_guest_pass', '');
	if ($pass === '') {
		$pass = bin2hex(random_bytes(6));
		$pdo->prepare(
			"INSERT INTO settings (`key`,`value`,`description`) VALUES ('smb_guest_pass',?,?)
			 ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`"
		)->execute([$pass, 'Fixed Samba credential for Wake-on-SMB guest shares (not a real secret — only used so Windows 11 24H2+ can sign the session)']);
	}
	// El usuario de sistema "wakelab" ya viene creado desde el Dockerfile
	// (useradd no funcionaría acá si nos llaman como www-data, no root).
	exec(sprintf(
		'printf %s | smbpasswd -s -a %s 2>&1',
		escapeshellarg("$pass\n$pass\n"),
		escapeshellarg(SMB_FIXED_USER)
	));
	return $pass;
}
const SMB_SHARES_DIR   = '/var/www/data/smb';
const SMB_INTERNAL_DIR = '/var/www/data/smb-internal';

function smbBatScript(string $ip, string $share, string $hostname, int $timeoutSec): string {
	$maxTries = max(1, (int)round($timeoutSec / 3));
	return "@echo off\r\n"
		. "color 0B\r\n"
		. "title WakeLab - Despertando {$hostname}\r\n"
		. "mode con cols=64 lines=20 >nul 2>&1\r\n"
		. "cls\r\n"
		. "echo ===============================================================\r\n"
		. "echo   WakeLab  -  Wake-on-SMB\r\n"
		. "echo ===============================================================\r\n"
		. "echo.\r\n"
		. "echo   Servidor:  {$hostname}\r\n"
		. "echo   IP real:   {$ip}\r\n"
		. "echo.\r\n"
		. "echo   No cierres esta ventana. En cuanto el servidor conteste, se\r\n"
		. "echo   abre sola la carpeta real.\r\n"
		. "echo.\r\n"
		. "set /a intentos=0\r\n"
		. "set /a maximo={$maxTries}\r\n"
		. ":loop\r\n"
		. "set /a intentos+=1\r\n"
		. "echo   Intento %intentos% de %maximo%...\r\n"
		. "ping -n 1 -w 1000 {$ip} | find \"TTL=\" >nul\r\n"
		. "if not errorlevel 1 goto despierto\r\n"
		. "if %intentos% GEQ %maximo% goto timeout\r\n"
		. "timeout /t 3 >nul\r\n"
		. "goto loop\r\n"
		. ":despierto\r\n"
		. "echo.\r\n"
		. "echo   Listo! Abriendo \\\\{$ip}\\{$share}...\r\n"
		. "timeout /t 1 >nul\r\n"
		. "start \"\" \"\\\\{$ip}\\{$share}\"\r\n"
		. "exit\r\n"
		. ":timeout\r\n"
		. "color 0C\r\n"
		. "echo.\r\n"
		. "echo   El servidor no contesto a tiempo. Intenta de nuevo mas tarde.\r\n"
		. "echo.\r\n"
		. "pause\r\n"
		. "exit\r\n";
}

function smbCommandScript(string $ip, string $share, string $hostname, int $timeoutSec): string {
	$maxTries = max(1, (int)round($timeoutSec / 3));
	return "#!/bin/bash\n"
		. "clear\n"
		. "echo -e \"\\033[1;36m===============================================================\\033[0m\"\n"
		. "echo -e \"\\033[1;36m  WakeLab  -  Wake-on-SMB\\033[0m\"\n"
		. "echo -e \"\\033[1;36m===============================================================\\033[0m\"\n"
		. "echo \"\"\n"
		. "echo \"  Servidor:  {$hostname}\"\n"
		. "echo \"  IP real:   {$ip}\"\n"
		. "echo \"\"\n"
		. "echo \"  No cierres esta ventana. En cuanto el servidor conteste, se\"\n"
		. "echo \"  abre sola la carpeta real.\"\n"
		. "echo \"\"\n"
		. "intentos=0\n"
		. "while true; do\n"
		. "  intentos=\$((intentos+1))\n"
		. "  echo \"  Intento \$intentos de {$maxTries}...\"\n"
		. "  if ping -c 1 -t 1 " . escapeshellarg($ip) . " >/dev/null 2>&1; then\n"
		. "    echo \"\"\n"
		. "    echo -e \"\\033[1;32m  Listo! Abriendo smb://{$ip}/{$share}...\\033[0m\"\n"
		. "    sleep 1\n"
		. "    open " . escapeshellarg("smb://{$ip}/{$share}") . "\n"
		. "    exit 0\n"
		. "  fi\n"
		. "  if [ \$intentos -ge {$maxTries} ]; then\n"
		. "    echo \"\"\n"
		. "    echo -e \"\\033[1;31m  El servidor no contesto a tiempo. Intenta de nuevo mas tarde.\\033[0m\"\n"
		. "    read -p \"  Presiona Enter para salir...\"\n"
		. "    exit 1\n"
		. "  fi\n"
		. "  sleep 3\n"
		. "done\n";
}

function smbShScript(string $ip, string $share, string $hostname, int $timeoutSec): string {
	$maxTries = max(1, (int)round($timeoutSec / 3));
	return "#!/bin/bash\n"
		. "clear\n"
		. "echo -e \"\\033[1;36m===============================================================\\033[0m\"\n"
		. "echo -e \"\\033[1;36m  WakeLab  -  Wake-on-SMB\\033[0m\"\n"
		. "echo -e \"\\033[1;36m===============================================================\\033[0m\"\n"
		. "echo \"\"\n"
		. "echo \"  Servidor:  {$hostname}\"\n"
		. "echo \"  IP real:   {$ip}\"\n"
		. "echo \"\"\n"
		. "echo \"  No cierres esta ventana. En cuanto el servidor conteste, se\"\n"
		. "echo \"  abre sola la carpeta real.\"\n"
		. "echo \"\"\n"
		. "intentos=0\n"
		. "while true; do\n"
		. "  intentos=\$((intentos+1))\n"
		. "  echo \"  Intento \$intentos de {$maxTries}...\"\n"
		. "  if ping -c 1 -W 1 " . escapeshellarg($ip) . " >/dev/null 2>&1; then\n"
		. "    echo \"\"\n"
		. "    echo -e \"\\033[1;32m  Listo! Abriendo smb://{$ip}/{$share}...\\033[0m\"\n"
		. "    sleep 1\n"
		. "    xdg-open " . escapeshellarg("smb://{$ip}/{$share}") . " 2>/dev/null || gio open " . escapeshellarg("smb://{$ip}/{$share}") . " 2>/dev/null\n"
		. "    exit 0\n"
		. "  fi\n"
		. "  if [ \$intentos -ge {$maxTries} ]; then\n"
		. "    echo \"\"\n"
		. "    echo -e \"\\033[1;31m  El servidor no contesto a tiempo. Intenta de nuevo mas tarde.\\033[0m\"\n"
		. "    read -p \"  Presiona Enter para salir...\"\n"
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

if (!empty($shares)) {
	ensureSmbFixedUser($pdo);
}

// Ping real, mismo chequeo que usa smb-preexec.php — decide si el share de
// hoy se sirve como carpeta con el launcher (apagado) o como redirect directo
// al share real vía "msdfs proxy" (ya prendido, sin mostrar ningún archivo).
function smbHostUp(string $ip): bool {
	$out = @shell_exec('ping -c1 -W1 ' . escapeshellarg($ip) . ' 2>/dev/null');
	return str_contains((string)$out, '1 received') || str_contains((string)$out, '1 packets received');
}

$conf = "[global]\n"
	. "   workgroup = WORKGROUP\n"
	. "   server string = WakeLab\n"
	. "   security = user\n"
	. "   map to guest = Bad User\n"
	. "   guest account = www-data\n"
	. "   server min protocol = SMB2\n"
	. "   server smb encrypt = off\n"
	. "   host msdfs = yes\n"
	. "   log level = 1\n"
	. "   log file = /var/log/samba/log.%m\n"
	. "   load printers = no\n"
	. "   printcap name = /dev/null\n"
	. "   disable spoolss = yes\n\n";

@mkdir(SMB_SHARES_DIR, 0755, true);
@mkdir(SMB_INTERNAL_DIR, 0755, true);

// Limpiar carpetas de shares que ya no están habilitados (borrados o destildados)
$activeNames = array_map(fn($s) => $s['share_name'], $shares);
foreach (glob(SMB_SHARES_DIR . '/*', GLOB_ONLYDIR) ?: [] as $existingDir) {
	if (!in_array(basename($existingDir), $activeNames, true)) {
		foreach (glob("$existingDir/*") ?: [] as $f) { if (is_file($f)) @unlink($f); }
		@rmdir($existingDir);
	}
}

// Limpiar wrappers de dfree huérfanos (de shares borrados/deshabilitados)
$activeIds = array_map(fn($s) => (int)$s['id'], $shares);
foreach (glob(SMB_INTERNAL_DIR . '/dfree-*.sh') ?: [] as $f) {
	if (preg_match('/dfree-(\d+)\.sh$/', $f, $m) && !in_array((int)$m[1], $activeIds, true)) {
		@unlink($f);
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

	if (smbHostUp($ip)) {
		// Ya está prendido — share puramente de redirect (msdfs proxy), sin
		// path: entrar a esta raíz lleva directo al share real, nada que ver
		// ni correr. Solo funciona así en Windows/Linux (macOS queda afuera
		// de este mecanismo, a propósito).
		smbCloseShareIfModeChanged($pdo, (int)$sh['id'], $name, 'proxy');
		$conf .= "[{$name}]\n"
			. "   msdfs root = yes\n"
			. "   msdfs proxy = \\\\{$ip}\\{$name}\n"
			. "   guest ok = yes\n"
			. "   valid users = " . SMB_FIXED_USER . ", www-data\n\n";
		continue;
	}

	smbCloseShareIfModeChanged($pdo, (int)$sh['id'], $name, 'folder');

	// Apagado — carpeta normal con el/los launcher(s), como siempre.
	// Limpiar archivos previos (por si se destildó algún sistema operativo)
	foreach (glob($dir . '/*') ?: [] as $f) {
		if (is_file($f)) @unlink($f);
	}

	if ((int)$sh['os_windows']) {
		$f = "{$dir}/Abrir-{$name}.bat";
		file_put_contents($f, smbBatScript($ip, $name, $hostname, $timeout));
		@chmod($f, 0755);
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

	// Disco: mientras está apagado/booteando no mostramos el número real
	// cacheado — ya no tiene sentido ahora que el modo "prendido" (redirect)
	// muestra el disco real y en vivo del servidor de verdad. Mostrar acá un
	// número viejo solo confunde (parece que ya está listo cuando no lo está).
	// Placeholder neutro (vacío, no "lleno") hasta que efectivamente prenda.
	$dfreeScript = SMB_INTERNAL_DIR . '/dfree-' . (int)$sh['id'] . '.sh';
	file_put_contents($dfreeScript, "#!/bin/bash\necho \"1024 1024\"\n");
	@chmod($dfreeScript, 0755);

	$conf .= "[{$name}]\n"
		. "   path = {$dir}\n"
		. "   guest ok = yes\n"
		. "   valid users = " . SMB_FIXED_USER . ", www-data\n"
		. "   read only = yes\n"
		. "   browseable = yes\n"
		// No usa root preexec: el script solo manda ping/WoL/llamadas HTTP y
		// escribe la DB — nada de eso necesita root, y correrlo como root
		// convertiría cualquier bug de escritura de archivos en la app (www-data)
		// en escalada a root vía este preexec. El usuario samba `wakelab` está
		// en el grupo www-data (ver Dockerfile) para poder escribir wakelab.db.
		. "   preexec = /usr/local/bin/wakelab-runner.sh /var/www/html/php/smb-preexec.php " . (int)$sh['server_id'] . "\n"
		. "   dfree command = {$dfreeScript}\n\n";
}

file_put_contents(SMB_CONF_PATH, $conf);
@chown(SMB_SHARES_DIR, 'www-data');
@exec('chown -R www-data:www-data ' . escapeshellarg(SMB_SHARES_DIR) . ' ' . escapeshellarg(SMB_INTERNAL_DIR) . ' 2>&1');

// smbd puede no estar corriendo todavía la primera vez (boot) — no es un error.
// "sudo -n" funciona tanto si nos llaman como root (boot) como si nos llaman
// como www-data (desde api.php) — ver /etc/sudoers.d/wakelab-smb.
@exec('sudo -n smbcontrol smbd reload-config 2>&1');

echo "smb-sync: " . count($shares) . " share(s) activo(s)\n";
