<?php
require_once __DIR__ . '/config.php';

$_dbLastEx = null;
for ($_dbAttempt = 0; $_dbAttempt < 3; $_dbAttempt++) {
	try {
		$dbPath = WAKELAB_DB_PATH;
		$dbDir  = dirname($dbPath);
		if (!is_dir($dbDir)) mkdir($dbDir, 0750, true);
		$pdo = new PDO('sqlite:' . $dbPath, null, null, [
			PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
			PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
		]);
		$pdo->exec('PRAGMA busy_timeout=65000');
		$pdo->exec('PRAGMA journal_mode=WAL');
		$pdo->exec('PRAGMA foreign_keys=ON');
		$_dbLastEx = null;
		break;
	} catch (PDOException $_dbEx) {
		$_dbLastEx = $_dbEx;
		if ($_dbAttempt < 2) usleep(300000);
	}
}
if ($_dbLastEx !== null) {
	error_log('[WakeLab] DB open failed after 3 attempts: ' . $_dbLastEx->getMessage() . ' | path=' . (defined('WAKELAB_DB_PATH') ? WAKELAB_DB_PATH : 'undefined') . ' | user=' . get_current_user() . ' | uid=' . getmyuid());
	http_response_code(500);
	die(json_encode(['status' => 'error', 'message' => 'DB connection failed']));
}
