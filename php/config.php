<?php
if (file_exists(__DIR__ . '/config.local.php')) require_once __DIR__ . '/config.local.php';

defined('WAKELAB_DB_PATH') || define('WAKELAB_DB_PATH', getenv('WAKELAB_DB_PATH') ?: '/var/www/data/wakelab.db');
defined('WAKELAB_SECRET')  || define('WAKELAB_SECRET',  getenv('WAKELAB_SECRET')  ?: '');

function wlEncrypt(string $value): string {
    if ($value === '') return $value;
    if (WAKELAB_SECRET === '') {
        // Fail loud, not silent: without a secret this value (SSH password, API
        // token, etc.) is about to be stored in plaintext in the DB.
        error_log('[WakeLab] WARNING: WAKELAB_SECRET is not set — storing a secret value in PLAINTEXT. Set the WAKELAB_SECRET env var to enable encryption at rest.');
        return $value;
    }
    $key = hash('sha256', WAKELAB_SECRET, true);
    $iv  = random_bytes(12);
    $tag = '';
    $enc = openssl_encrypt($value, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    return 'enc:' . base64_encode($iv . $tag . $enc);
}

function wlDecrypt(string $value): string {
    if (!str_starts_with($value, 'enc:')) return $value;
    if (WAKELAB_SECRET === '') return '';
    $key = hash('sha256', WAKELAB_SECRET, true);
    $raw = base64_decode(substr($value, 4));
    $dec = openssl_decrypt(
        substr($raw, 28), 'aes-256-gcm', $key,
        OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16)
    );
    return $dec !== false ? $dec : '';
}
