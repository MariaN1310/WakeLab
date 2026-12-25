-- ============================================================
-- WakeLab — SQLite Schema
-- ============================================================
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- ────────────────────────────────────────────────────────────
-- 1. SERVIDORES
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS servers (
    id                INTEGER PRIMARY KEY,
    hostname          TEXT    NOT NULL UNIQUE,
    ip                TEXT    NOT NULL,
    port              INTEGER NOT NULL DEFAULT 8006,
    mac               TEXT    NOT NULL DEFAULT '',
    role              TEXT    NOT NULL DEFAULT 'pve',
    hypervisor_type   TEXT    NOT NULL DEFAULT 'pve'
        CHECK(hypervisor_type IN ('pve','pbs','truenas','omv','linux','windows','generic')),
    notes             TEXT,
    url               TEXT    DEFAULT NULL,
    last_seen         TEXT    DEFAULT CURRENT_TIMESTAMP,
    api_enabled       INTEGER DEFAULT 0,
    proxmox_server_id INTEGER DEFAULT NULL,
    proxmox_vmid      INTEGER DEFAULT NULL,
    depends_on_server_id INTEGER DEFAULT NULL,
    ups_managed       INTEGER NOT NULL DEFAULT 0,
    ups_priority      INTEGER NOT NULL DEFAULT 10,
    ups_last_state    TEXT    DEFAULT NULL,
    ups_ignore_delay  INTEGER NOT NULL DEFAULT 0,
    ups_last_resort   INTEGER NOT NULL DEFAULT 0
);

-- ────────────────────────────────────────────────────────────
-- 2. TOKENS / CREDENCIALES DE API
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS api_tokens (
    server_id    INTEGER PRIMARY KEY,
    auth_type    TEXT NOT NULL DEFAULT 'pve_token'
        CHECK(auth_type IN ('pve_token','pbs_token','truenas_apikey','omv_password','none')),
    api_user     TEXT NOT NULL DEFAULT 'root@pam',
    token_id     TEXT NOT NULL DEFAULT '',
    token_secret TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- ────────────────────────────────────────────────────────────
-- 3. SCHEDULES DE SERVIDORES
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS schedules (
    server_id       INTEGER PRIMARY KEY,
    boot_time       TEXT,
    shutdown_time   TEXT,
    method          TEXT    DEFAULT 'Wake on LAN',
    active          INTEGER DEFAULT 0,
    shutdown_active INTEGER DEFAULT 0,
    days_json       TEXT,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- ────────────────────────────────────────────────────────────
-- 4. IDLE CONFIG
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS idle_config (
    server_id            INTEGER PRIMARY KEY,
    idle_limit_sec       INTEGER DEFAULT 1800,
    check_interval_sec   INTEGER DEFAULT 300,
    detectors_json       TEXT,
    detector_params_json TEXT,
    remote_path          TEXT    DEFAULT '/usr/local/bin/idle-shutdown.sh',
    active               INTEGER DEFAULT 1,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- ────────────────────────────────────────────────────────────
-- 5. EVENTOS / LOGS
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY,
    timestamp  TEXT    DEFAULT CURRENT_TIMESTAMP,
    server_id  INTEGER NULL,
    level      TEXT    DEFAULT 'info'
        CHECK(level IN ('ok','warn','err','info')),
    message    TEXT,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE SET NULL
);

-- ────────────────────────────────────────────────────────────
-- 6. SETTINGS
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS settings (
    `key`         TEXT NOT NULL PRIMARY KEY,
    `value`       TEXT NOT NULL,
    `description` TEXT NOT NULL DEFAULT '',
    updated_at    TEXT DEFAULT CURRENT_TIMESTAMP
);

-- ────────────────────────────────────────────────────────────
-- 7. UPS EVENTS
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS ups_events (
    id             INTEGER PRIMARY KEY,
    event          TEXT    NOT NULL,
    ups_name       TEXT    DEFAULT NULL,
    hosts_affected TEXT    DEFAULT NULL,
    status         TEXT    NOT NULL DEFAULT 'processed',
    created_at     TEXT    NOT NULL
);

-- ────────────────────────────────────────────────────────────
-- 8. SCHEDULES DE GUESTS (VMs / LXCs via Proxmox API)
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS guest_schedules (
    id              INTEGER PRIMARY KEY,
    server_id       INTEGER NOT NULL,
    vmid            INTEGER NOT NULL,
    vmtype          TEXT    NOT NULL DEFAULT 'qemu'
        CHECK(vmtype IN ('qemu','lxc')),
    boot_time       TEXT    DEFAULT NULL,
    shutdown_time   TEXT    DEFAULT NULL,
    boot_active     INTEGER DEFAULT 1,
    shutdown_active INTEGER DEFAULT 0,
    UNIQUE (server_id, vmid),
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- ────────────────────────────────────────────────────────────
-- 9. IDLE CONFIG DE GUESTS
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS guest_idle (
    id             INTEGER PRIMARY KEY,
    server_id      INTEGER NOT NULL,
    vmid           INTEGER NOT NULL,
    vmtype         TEXT    NOT NULL DEFAULT 'qemu'
        CHECK(vmtype IN ('qemu','lxc')),
    idle_limit_sec INTEGER DEFAULT 1800,
    active         INTEGER DEFAULT 1,
    UNIQUE (server_id, vmid),
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- ────────────────────────────────────────────────────────────
-- 10. METADATA DE GUESTS
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS guest_meta (
    server_id  INTEGER NOT NULL,
    vmid       INTEGER NOT NULL,
    url        TEXT    DEFAULT NULL,
    notes      TEXT    DEFAULT NULL,
    PRIMARY KEY (server_id, vmid),
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- ────────────────────────────────────────────────────────────
-- 11. USUARIOS
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS usuarios (
    id            INTEGER PRIMARY KEY,
    usuario       TEXT NOT NULL UNIQUE,
    email         TEXT NOT NULL UNIQUE,
    contrasena    TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'admin',
    session_token TEXT DEFAULT NULL,
    reset_token   TEXT DEFAULT NULL,
    reset_expires TEXT DEFAULT NULL,
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ────────────────────────────────────────────────────────────
-- 12. WAKE PROXY
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS wake_proxies (
    id               INTEGER PRIMARY KEY,
    name             TEXT    NOT NULL,
    domain           TEXT    NOT NULL UNIQUE,
    server_id        INTEGER NOT NULL,
    guest_vmid       INTEGER DEFAULT NULL,
    guest_vmtype     TEXT    DEFAULT NULL
        CHECK(guest_vmtype IN ('qemu','lxc') OR guest_vmtype IS NULL),
    docker_container TEXT    DEFAULT NULL,
    dest_ip          TEXT    NOT NULL,
    dest_port        INTEGER NOT NULL,
    dest_protocol    TEXT    DEFAULT 'http'
        CHECK(dest_protocol IN ('http','https')),
    boot_timeout_sec INTEGER DEFAULT 240,
    active           INTEGER DEFAULT 1,
    last_proxy_hit   TEXT    DEFAULT NULL,
    created_at       TEXT    DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- ────────────────────────────────────────────────────────────
-- 13. SESIONES DE HOST
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS host_sessions (
    id         INTEGER PRIMARY KEY,
    server_id  INTEGER NOT NULL,
    started_at TEXT    NOT NULL,
    ended_at   TEXT    DEFAULT NULL,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- ────────────────────────────────────────────────────────────
-- 14. WEB PUSH SUBSCRIPTIONS
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS push_subscriptions (
    id            INTEGER PRIMARY KEY,
    endpoint_hash TEXT    NOT NULL UNIQUE,
    endpoint      TEXT    NOT NULL,
    p256dh        TEXT    NOT NULL,
    auth          TEXT    NOT NULL,
    created_at    TEXT    DEFAULT CURRENT_TIMESTAMP
);

-- ────────────────────────────────────────────────────────────
-- 15. WAKE-ON-SMB
-- ────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS smb_shares (
    id                INTEGER PRIMARY KEY,
    server_id         INTEGER NOT NULL,
    share_name        TEXT    NOT NULL UNIQUE,
    enabled           INTEGER NOT NULL DEFAULT 0,
    os_windows        INTEGER NOT NULL DEFAULT 1,
    os_mac            INTEGER NOT NULL DEFAULT 0,
    os_linux          INTEGER NOT NULL DEFAULT 0,
    boot_timeout_sec  INTEGER NOT NULL DEFAULT 1200,
    drive_letter      TEXT    DEFAULT NULL,
    disk_total_bytes  INTEGER DEFAULT NULL,
    disk_used_bytes   INTEGER DEFAULT NULL,
    disk_updated_at   TEXT    DEFAULT NULL,
    created_at        TEXT    DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

-- ────────────────────────────────────────────────────────────
-- Indexes
-- ────────────────────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_events_timestamp  ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_server     ON events(server_id);
CREATE INDEX IF NOT EXISTS idx_events_level      ON events(level, timestamp);
CREATE INDEX IF NOT EXISTS idx_ups_evt_created   ON ups_events(created_at);
CREATE INDEX IF NOT EXISTS idx_servers_type      ON servers(hypervisor_type);
CREATE INDEX IF NOT EXISTS idx_servers_ups       ON servers(ups_managed);
CREATE INDEX IF NOT EXISTS idx_hs_server         ON host_sessions(server_id);
CREATE INDEX IF NOT EXISTS idx_hs_started        ON host_sessions(started_at);
CREATE INDEX IF NOT EXISTS idx_wp_server         ON wake_proxies(server_id);
CREATE INDEX IF NOT EXISTS idx_usuarios_session  ON usuarios(session_token);
CREATE INDEX IF NOT EXISTS idx_usuarios_reset    ON usuarios(reset_token);
CREATE INDEX IF NOT EXISTS idx_push_hash         ON push_subscriptions(endpoint_hash);

-- ────────────────────────────────────────────────────────────
-- Seed settings
-- ────────────────────────────────────────────────────────────
INSERT INTO settings (`key`, `value`, `description`) VALUES
  ('polling_interval_sec', '30',  'Intervalo de polling del frontend (segundos)'),
  ('api_timeout_sec',      '6',   'Timeout de llamadas a la API de hypervisores (segundos)'),
  ('status_cache_ttl_sec', '25',  'TTL del cache de get_status en el backend (segundos)'),
  ('ping_timeout_sec',     '3',   'Timeout del ping TCP por servidor (segundos)')
ON CONFLICT(`key`) DO UPDATE SET `description`=excluded.`description`;

INSERT INTO settings (`key`, `value`, `description`) VALUES
  ('tpl_server_down',
   '🔴 {hostname} not responding\nNo activity on {ip} since {time}. Check connectivity or hardware status.\n---\n⚠️ {hostname} offline · {date} {time}\nHost {ip} stopped responding. Could be a power cut, unexpected reboot or network failure.\n---\n{hostname} is down.\nIP: {ip} · Last seen: {time} · Check the device.',
   'Notification template server offline'),
  ('tpl_server_up',
   '✅ {hostname} back online\n{ip} started responding again at {time}. All good.\n---\n🟢 {hostname} is back · {time}\nHost {ip} is online. Everything is operational.\n---\n{hostname} responding ✅\nConnectivity restored on {ip} · {datetime}',
   'Notification template server online'),
  ('tpl_schedule',
   '📅 Schedule executed · {hostname}\nAction completed at {time}. IP: {ip}\n---\n⏱ {hostname} · {time}\n{body}\n---\n🕐 Schedule · {date}\n{hostname} ({ip}) ran the scheduled action at {time}.',
   'Notification template schedule'),
  ('tpl_idle',
   '💤 {hostname} shut down due to inactivity\nExtended inactivity detected. Shutdown executed at {time}.\n---\n🌙 {hostname} idle · {time}\nNo activity recorded during the configured period. Automatic shutdown performed.\n---\n💤 Idle shutdown · {hostname} ({ip})\nShut down due to inactivity. Power it on manually when needed.',
   'Notification template idle shutdown'),
  ('tpl_error',
   '❌ Error on {hostname} · {time}\n{body}\n---\n⚠️ WakeLab · issue detected\nHost: {hostname} ({ip}) · {time}\n{body}\n---\n🔧 {hostname} · {time}\n{body} Check the logs for more detail.',
   'Notification template error'),
  ('tpl_guest_unknown',
   '❓ {hostname} unknown state · {time}\n{body}\n---\n⚠️ Guest {hostname} has been in unknown state for a while · {datetime}\nCheck the hypervisor.\n---\n🔍 {hostname} not reporting state · {time}\n{body}',
   'Notification template guest unknown'),
  ('tpl_default_server_down',
   '🔴 {hostname} not responding\nNo activity on {ip} since {time}. Check connectivity or hardware status.\n---\n⚠️ {hostname} offline · {date} {time}\nHost {ip} stopped responding. Could be a power cut, unexpected reboot or network failure.\n---\n{hostname} is down.\nIP: {ip} · Last seen: {time} · Check the device.',
   'Immutable default server_down'),
  ('tpl_default_server_up',
   '✅ {hostname} back online\n{ip} started responding again at {time}. All good.\n---\n🟢 {hostname} is back · {time}\nHost {ip} is online. Everything is operational.\n---\n{hostname} responding ✅\nConnectivity restored on {ip} · {datetime}',
   'Immutable default server_up'),
  ('tpl_default_schedule',
   '📅 Schedule executed · {hostname}\nAction completed at {time}. IP: {ip}\n---\n⏱ {hostname} · {time}\n{body}\n---\n🕐 Schedule · {date}\n{hostname} ({ip}) ran the scheduled action at {time}.',
   'Immutable default schedule'),
  ('tpl_default_idle',
   '💤 {hostname} shut down due to inactivity\nExtended inactivity detected. Shutdown executed at {time}.\n---\n🌙 {hostname} idle · {time}\nNo activity recorded during the configured period. Automatic shutdown performed.\n---\n💤 Idle shutdown · {hostname} ({ip})\nShut down due to inactivity. Power it on manually when needed.',
   'Immutable default idle'),
  ('tpl_default_error',
   '❌ Error on {hostname} · {time}\n{body}\n---\n⚠️ WakeLab · issue detected\nHost: {hostname} ({ip}) · {time}\n{body}\n---\n🔧 {hostname} · {time}\n{body} Check the logs for more detail.',
   'Immutable default error'),
  ('tpl_default_guest_unknown',
   '❓ {hostname} unknown state · {time}\n{body}\n---\n⚠️ Guest {hostname} has been in unknown state for a while · {datetime}\nCheck the hypervisor.\n---\n🔍 {hostname} not reporting state · {time}\n{body}',
   'Default inmutable guest_unknown')
ON CONFLICT(`key`) DO NOTHING;
