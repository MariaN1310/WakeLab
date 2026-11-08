#!/usr/bin/env php
<?php
// Invocado por Samba (dfree command) para mostrar el uso de disco real del
// servidor aunque esté apagado — usa el último valor que WakeLab cacheó la
// última vez que el servidor estaba prendido (ver smb_shares + api.php).
// Samba agrega automáticamente el path del share como segundo argumento;
// no lo necesitamos, el share_id ya nos alcanza.
//
// Salida esperada por Samba: "<bloques_totales> <bloques_disponibles>"
// en bloques de 1024 bytes.

$projectRoot = __DIR__;
require $projectRoot . '/db.php';

$shareId = (int)($argv[1] ?? 0);

$total = 0;
$avail = 0;

if ($shareId) {
	$stmt = $pdo->prepare("SELECT disk_total_bytes, disk_used_bytes FROM smb_shares WHERE id = ? LIMIT 1");
	$stmt->execute([$shareId]);
	$row = $stmt->fetch();
	if ($row && $row['disk_total_bytes']) {
		$totalBytes = (int)$row['disk_total_bytes'];
		$usedBytes  = (int)($row['disk_used_bytes'] ?? 0);
		$total = intdiv($totalBytes, 1024);
		$avail = intdiv(max(0, $totalBytes - $usedBytes), 1024);
	}
}

// Nunca devolver 0/0 — Samba lo puede interpretar como disco lleno
if ($total <= 0) { $total = 1024; $avail = 1024; }

echo "{$total} {$avail}\n";
