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

$stmt = $pdo->prepare("SELECT id, ip, mac, hostname FROM servers WHERE id = ? LIMIT 1");
$stmt->execute([$serverId]);
$srv = $stmt->fetch();
if (!$srv) exit(0);

// Ya está arriba — no hace falta mandar nada
$pingOut = @shell_exec('ping -c1 -W1 ' . escapeshellarg($srv['ip']) . ' 2>/dev/null');
$hostUp  = str_contains((string)$pingOut, '1 received') || str_contains((string)$pingOut, '1 packets received');
if ($hostUp) exit(0);

$mac = preg_replace('/[^a-f0-9]/i', '', $srv['mac'] ?? '');
if (strlen($mac) === 12) {
	$udp = @socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
	if ($udp) {
		socket_set_option($udp, SOL_SOCKET, SO_BROADCAST, 1);
		$packet = str_repeat("\xff", 6) . str_repeat(hex2bin($mac), 16);
		@socket_sendto($udp, $packet, strlen($packet), 0, '255.255.255.255', 9);
		socket_close($udp);
	}
	try {
		$pdo->prepare(
			"INSERT INTO events (server_id, level, message, timestamp) VALUES (?, 'info', ?, datetime('now'))"
		)->execute([$serverId, "Wake-on-SMB: WoL enviado para '{$srv['hostname']}'"]);
	} catch (Throwable) {}
}
exit(0);
