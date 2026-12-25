#!/usr/bin/env php
<?php
// Invocado por Samba (root preexec) apenas alguien se conecta a un share de
// Wake-on-SMB. Recibe el server_id (fijo, grabado en smb.conf por
// smb-sync.php) y manda WoL si el servidor todavía no responde.
// Debe ser rápido y nunca bloquear la conexión del cliente — todo best-effort.

$projectRoot = __DIR__;
require $projectRoot . '/db.php';

$serverId = (int)($argv[1] ?? 0);
if (!$serverId) exit(0);

$stmt = $pdo->prepare("SELECT * FROM servers WHERE id = ? LIMIT 1");
$stmt->execute([$serverId]);
$srv = $stmt->fetch();
if (!$srv) exit(0);

function smbSendWol(string $mac): bool {
	$mac = preg_replace('/[^a-f0-9]/i', '', $mac);
	if (strlen($mac) !== 12) return false;
	$udp = @socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
	if (!$udp) return false;
	socket_set_option($udp, SOL_SOCKET, SO_BROADCAST, 1);
	$packet = str_repeat("\xff", 6) . str_repeat(hex2bin($mac), 16);
	@socket_sendto($udp, $packet, strlen($packet), 0, '255.255.255.255', 9);
	socket_close($udp);
	return true;
}

function smbPing(string $ip): bool {
	$out = @shell_exec('ping -c1 -W1 ' . escapeshellarg($ip) . ' 2>/dev/null');
	return str_contains((string)$out, '1 received') || str_contains((string)$out, '1 packets received');
}

// Mismo mecanismo que usa el botón "wake" del dashboard y los horarios (ver
// setPendingAction en php/api.php) — sin esto, cuando el server efectivamente
// prende, el sistema de notificaciones no encuentra ninguna acción asociada
// y lo marca como "encendido externo/inesperado" (alarma pensada para detectar
// que alguien prendió algo SIN pasar por WakeLab) — una falsa alarma en cada
// uso normal de Wake-on-SMB si no se registra acá.
function smbSetPendingAction(PDO $pdo, int $srvId, string $action): void {
	try {
		$val = json_encode(['action' => $action, 'ts' => time()]);
		$pdo->prepare(
			"INSERT INTO settings (`key`,`value`) VALUES (?,?)
			 ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`"
		)->execute(['pa_' . $srvId, $val]);
	} catch (Throwable) {}
}

function smbPreexecLog(PDO $pdo, int $serverId, string $level, string $msg): void {
	try {
		$pdo->prepare(
			"INSERT INTO events (server_id, level, message, timestamp) VALUES (?, ?, ?, datetime('now'))"
		)->execute([$serverId, $level, $msg]);
	} catch (Throwable) {}
}

// Evita spamear el log: Explorer/Finder reconectan el share varias veces
// mientras uno navega la carpeta — un evento por servidor cada 60s alcanza.
function smbPreexecThrottled(PDO $pdo, int $serverId, int $windowSec, string $kind = 'seen'): bool {
	$key = "smbpx_{$kind}_{$serverId}";
	try {
		$stmt = $pdo->prepare("SELECT `value` FROM settings WHERE `key`=? LIMIT 1");
		$stmt->execute([$key]);
		$last = (int)($stmt->fetchColumn() ?: 0);
		if (time() - $last < $windowSec) return true;
		$pdo->prepare(
			"INSERT INTO settings (`key`,`value`) VALUES (?,?)
			 ON CONFLICT(`key`) DO UPDATE SET `value`=excluded.`value`"
		)->execute([$key, (string)time()]);
	} catch (Throwable) {}
	return false;
}

$pingOut = @shell_exec('ping -c1 -W1 ' . escapeshellarg($srv['ip']) . ' 2>/dev/null');
$hostUp  = str_contains((string)$pingOut, '1 received') || str_contains((string)$pingOut, '1 packets received');

if ($hostUp) {
	// Ya está arriba — no hace falta mandar WoL, pero sí dejar registrado el
	// acceso y, si el dashboard todavía no lo había notado (nadie con la
	// pestaña abierta), disparar el resync acá mismo para que la PRÓXIMA
	// conexión ya entre en modo redirect directo en vez de mostrar el
	// launcher. En background — nunca frenar la conexión actual por esto.
	if (!smbPreexecThrottled($pdo, $serverId, 60)) {
		smbPreexecLog($pdo, $serverId, 'info', "Wake-on-SMB: acceso a '{$srv['hostname']}' (ya estaba prendido)");
		@shell_exec('/usr/local/bin/wakelab-runner.sh /var/www/html/php/smb-sync.php > /dev/null 2>&1 &');
	}
	exit(0);
}

// Todavía apagado — evita reenviar WoL/golpear la API de Proxmox en cada
// reintento si Explorer/Finder insisten seguido mientras esperan: alcanza
// con reintentar cada 15s, no en cada conexión.
if (smbPreexecThrottled($pdo, $serverId, 15, 'wake')) exit(0);

// 1. ¿Depende de otro server (ej. es una VM y el host todavía está apagado)?
// Mismo patrón que ya usa el botón "wake" del dashboard (php/api.php, cmd=wol).
$depId = (int)($srv['depends_on_server_id'] ?? 0);
if ($depId) {
	$depStmt = $pdo->prepare("SELECT * FROM servers WHERE id=?");
	$depStmt->execute([$depId]);
	$dep = $depStmt->fetch();
	if ($dep && !smbPing($dep['ip'])) {
		if (smbSendWol($dep['mac'] ?? '')) {
			smbPreexecLog($pdo, $depId, 'info', "Wake-on-SMB: WoL a '{$dep['hostname']}' (dependencia de '{$srv['hostname']}')");
			smbSetPendingAction($pdo, $depId, 'manual_wol');
			// La VM también va a terminar prendiendo (sea por nuestro paso 2 o por
			// "iniciar al arranque" de Proxmox) — marcarla también así no se la
			// alarma como encendido externo cuando efectivamente aparezca online.
			smbSetPendingAction($pdo, $serverId, 'manual_wol');
		}
		smbPreexecLog($pdo, $serverId, 'info', "Wake-on-SMB: acceso a '{$srv['hostname']}' — esperando a que '{$dep['hostname']}' arranque primero");
		exit(0); // el host base todavía está apagado, recién en la próxima conexión tiene sentido intentar la API/VM
	}
}

// 2. ¿Es una VM de Proxmox? Arrancarla vía API (el host ya está arriba, por 1).
$pveVmid  = (int)($srv['proxmox_vmid']      ?? 0);
$pveSrvId = (int)($srv['proxmox_server_id'] ?? 0);
if ($pveVmid && $pveSrvId) {
	try {
		$pveSrvStmt = $pdo->prepare("SELECT * FROM servers WHERE id=?");
		$pveSrvStmt->execute([$pveSrvId]);
		$pveSrv = $pveSrvStmt->fetch();
		$tokStmt = $pdo->prepare("SELECT * FROM api_tokens WHERE server_id=?");
		$tokStmt->execute([$pveSrvId]);
		$tok = $tokStmt->fetch();
		if ($pveSrv && $tok) {
			require_once __DIR__ . '/hyp_client.php';
			require_once __DIR__ . '/pve.php';
			$client = HypFactory::make($pveSrv, $tok);
			if ($client instanceof PVEClient) {
				$ok = $client->startGuest($pveVmid);
				if ($ok) smbSetPendingAction($pdo, $serverId, 'manual_wol');
				smbPreexecLog($pdo, $serverId, $ok ? 'info' : 'warn', $ok
					? "Wake-on-SMB: acceso a '{$srv['hostname']}' — VM {$pveVmid} iniciada vía Proxmox ({$pveSrv['hostname']})"
					: "Wake-on-SMB: acceso a '{$srv['hostname']}' — error iniciando la VM {$pveVmid} vía Proxmox: " . json_encode($client->lastError));
			}
		} else {
			smbPreexecLog($pdo, $serverId, 'warn', "Wake-on-SMB: acceso a '{$srv['hostname']}' pero no hay token de API para arrancar la VM");
		}
	} catch (Throwable $e) {
		smbPreexecLog($pdo, $serverId, 'warn', "Wake-on-SMB: acceso a '{$srv['hostname']}' — excepción arrancando la VM: " . $e->getMessage());
	}
	exit(0);
}

// 3. Bare metal con MAC propia — WoL directo, como siempre.
if (smbSendWol($srv['mac'] ?? '')) {
	smbSetPendingAction($pdo, $serverId, 'manual_wol');
	smbPreexecLog($pdo, $serverId, 'info', "Wake-on-SMB: acceso a '{$srv['hostname']}' — WoL enviado");
} else {
	smbPreexecLog($pdo, $serverId, 'warn', "Wake-on-SMB: acceso a '{$srv['hostname']}' pero no tiene MAC ni VM configurada, no se pudo despertar");
}
exit(0);
