<?php
/**
 * WakeNotify — unified notification dispatcher
 *
 * Channels:
 *   - Web push (via WakePush / push.php)
 *   - Telegram Bot API
 *   - Email via SMTP (SmtpMailer)
 *
 * Usage:
 *   WakeNotify::notifyAll($pdo, [
 *       'title' => '🟢 Server online',
 *       'body'  => 'pve01 came back online',
 *       'tag'   => 'server-1',
 *       'url'   => './',
 *   ], 'server_up');
 */
require_once __DIR__ . '/i18n.php'; // para t() — ninguno de los callers (api.php, schedule-runner.php, webhook.php) lo carga

class WakeNotify
{
    private const EVT_KEYS = ['server_down', 'server_up', 'schedule', 'idle', 'error', 'guest_unknown', 'wake_timeout', 'ups'];

    // ─────────────────────────────────────────────────────────────
    // Public API
    // ─────────────────────────────────────────────────────────────

    /**
     * Fires notifications on all active channels for the given event.
     * Individual failures are silent (no exception thrown).
     *
     * @param array  $payload  ['title', 'body', 'tag', 'url']
     * @param string $event    E.g.: server_up | server_down | schedule | idle | error | test
     */
    public static function notifyAll(PDO $pdo, array $payload, string $event, int $srvId = 0): void
    {
        // ── Snooze global ─────────────────────────────────────────
        if ($event !== 'test') {
            $snoozeUntil = (int)self::setting($pdo, 'notify_snooze_until', '0');
            if ($snoozeUntil > 0 && time() < $snoozeUntil) return;
        }

        // ── Toggle per-host ───────────────────────────────────────
        if ($event !== 'test' && $srvId > 0 && self::setting($pdo, "srv_{$srvId}_notify_{$event}", '1') === '0') return;

        // ── Push web ──────────────────────────────────────────────
        if (file_exists(__DIR__ . '/push.php')) {
            try {
                require_once __DIR__ . '/push.php';
                WakePush::notifyAll($pdo, $payload, $event);
            } catch (Throwable) {}
        }

        // ── Telegram ──────────────────────────────────────────────
        if (self::channelEnabled($pdo, 'telegram', $event)) {
            $token  = self::setting($pdo, 'telegram_token',   '');
            $chatId = self::setting($pdo, 'telegram_chat_id', '');
            if ($token !== '' && $chatId !== '') {
                try {
                    $enhanced = self::enhanceTelegramMessage($pdo, $payload, $event);
                    if ($enhanced !== '') {
                        self::sendTelegram($token, $chatId, $enhanced, true);
                    } else {
                        $title = $payload['title'] ?? 'WakeLab';
                        $body  = $payload['body']  ?? '';
                        $text  = "<b>" . htmlspecialchars($title) . "</b>\n" . htmlspecialchars($body);
                        self::sendTelegram($token, $chatId, $text, true);
                    }
                } catch (Throwable) {}
            }
        }

        // ── Email ─────────────────────────────────────────────────
        if (self::channelEnabled($pdo, 'email', $event)) {
            $cfg = self::emailConfig($pdo);
            if ($cfg['host'] !== '' && $cfg['to'] !== '') {
                try {
                    $subject = ($payload['title'] ?? 'WakeLab') . ' — ' . ($payload['body'] ?? '');
                    $html    = self::emailHtml($payload, $cfg['wakelab_url'] ?? '');
                    self::sendEmail($cfg, $subject, $html);
                } catch (Throwable) {}
            }
        }
    }

    // ─────────────────────────────────────────────────────────────
    // Telegram
    // ─────────────────────────────────────────────────────────────

    /**
     * Sends a Telegram message.
     * @param bool $html  true = parse_mode HTML, false = plain text (for AI-enhanced messages)
     * @return array ['code' => int, 'body' => string]
     * @throws RuntimeException if curl fails
     */
    public static function sendTelegram(string $token, string $chatId, string $text, bool $html = true): array
    {
        $url = "https://api.telegram.org/bot{$token}/sendMessage";
        $params = ['chat_id' => $chatId, 'text' => $text];
        if ($html) $params['parse_mode'] = 'HTML';

        $ch  = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => json_encode($params),
            CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 10,
            CURLOPT_SSL_VERIFYPEER => false,
        ]);
        $resp = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err  = curl_error($ch);
        curl_close($ch);

        if ($resp === false) throw new RuntimeException("Telegram curl error: {$err}");

        $decoded = json_decode($resp, true);
        if (!($decoded['ok'] ?? false)) {
            throw new RuntimeException("Telegram API error: " . ($decoded['description'] ?? $resp));
        }
        return ['code' => $code, 'body' => $resp];
    }

    /**
     * Generates the Telegram message for the given event.
     * Tries AI first (if enabled); falls back to templates if it fails or is off.
     * Returns '' → caller sends the original plain message.
     */
    public static function enhanceTelegramMessage(PDO $pdo, array $payload, string $event = ''): string
    {
        if ($event === '') return '';

        // ── Try AI ────────────────────────────────────────────────
        if (self::setting($pdo, 'ai_enabled', '0') === '1') {
            try {
                require_once __DIR__ . '/ai.php';
                $aiMsg = WakeAI::generate($pdo, array_merge($payload, ['event' => $event]));
                if ($aiMsg !== '') return $aiMsg;
            } catch (Throwable $e) {
                error_log('[WakeLab notify] AI failed: ' . $e->getMessage());
            }
        }

        // ── Fallback: templates from DB ──────────────────────────
        // For server_down with an intentional action, the generic template ("No activity") does not apply —
        // JS already built the correct title ("shutdown by schedule", etc.)
        $intentionalShutdowns = ['manual_shutdown','schedule_shutdown','idle_shutdown',
                                 'ups_shutdown','ups_shutdown_timer','host_shutdown'];
        $pa = $payload['pending_action'] ?? null;
        if ($event === 'server_down' && in_array($pa, $intentionalShutdowns)) return '';

        $raw = self::setting($pdo, "tpl_{$event}", '');
        if ($raw === '') return '';
        // Si es el default en inglés sin tocar, t() lo traduce; si el usuario ya
        // lo personalizó, no matchea ninguna clave del diccionario y queda igual.
        $raw = t($raw);
        $variants = array_values(array_filter(array_map('trim', explode("\n---\n", $raw))));
        if (empty($variants)) return '';
        return self::fillTemplate($variants[array_rand($variants)], $payload);
    }

    /**
     * Replace all supported placeholders in a template string.
     * Available: {title} {body} {hostname} {ip} {datetime} {date} {time}
     *            {saludo} {momento} {diasemana}
     */
    public static function fillTemplate(string $tpl, array $payload): string
    {
        $tz = getenv('TZ') ?: 'America/Argentina/Buenos_Aires';
        date_default_timezone_set($tz);

        $hostname = $payload['hostname'] ?? self::extractHostname($payload['title'] ?? '');
        $ip       = $payload['ip']       ?? '';

        $h = (int)date('G');
        if ($h >= 6 && $h < 12)      { $saludo = 'Good morning';   $momento = 'in the morning'; }
        elseif ($h >= 12 && $h < 15) { $saludo = 'Good afternoon'; $momento = 'at noon'; }
        elseif ($h >= 15 && $h < 20) { $saludo = 'Good afternoon'; $momento = 'in the afternoon'; }
        elseif ($h >= 20)             { $saludo = 'Good evening';   $momento = 'at night'; }
        else                          { $saludo = 'Good evening';   $momento = 'in the early hours'; }

        $dias      = ['Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday'];
        $diasemana = $dias[(int)date('w')];

        return str_replace(
            ['{title}','{body}','{hostname}','{ip}','{datetime}','{date}','{time}','{saludo}','{momento}','{diasemana}'],
            [
                $payload['title'] ?? '',
                $payload['body']  ?? '',
                $hostname, $ip,
                date('d/m/Y H:i'), date('d/m/Y'), date('H:i'),
                $saludo, $momento, $diasemana,
            ],
            $tpl
        );
    }

    /** Extracts hostname from a title like "🔴 pve01 offline" → "pve01" */
    private static function extractHostname(string $title): string
    {
        $stripped = trim(preg_replace('/^[\x{1F000}-\x{1FFFF}\x{2600}-\x{27FF}\s]+/u', '', $title));
        if (preg_match('/^([a-zA-Z0-9][\w.\-]*)/u', $stripped, $m)) return $m[1];
        return '';
    }


    // ─────────────────────────────────────────────────────────────
    // Email
    // ─────────────────────────────────────────────────────────────

    /**
     * Sends an email using SmtpMailer.
     * @throws RuntimeException if the connection or SMTP authentication fails
     */
    public static function sendEmail(array $cfg, string $subject, string $html): void
    {
        require_once __DIR__ . '/lib/SmtpMailer.php';
        $m = new SmtpMailer(
            $cfg['host'],
            (int) ($cfg['port'] ?? 587),
            $cfg['secure'] ?? 'tls'
        );
        if (($cfg['user'] ?? '') !== '') {
            $m->auth($cfg['user'], $cfg['pass'] ?? '');
        }
        $m->send(
            $cfg['from']      ?? $cfg['user'] ?? '',
            $cfg['from_name'] ?? 'WakeLab',
            $cfg['to'],
            $subject,
            $html
        );
    }

    // ─────────────────────────────────────────────────────────────
    // Helpers internos
    // ─────────────────────────────────────────────────────────────

    /** Checks if a channel is enabled globally AND for the given event */
    private static function channelEnabled(PDO $pdo, string $channel, string $event): bool
    {
        if (self::setting($pdo, "{$channel}_enabled", '0') !== '1') return false;
        // 'test' siempre pasa (omite toggle de evento)
        if ($event === 'test') return true;
        return self::setting($pdo, "notify_event_{$event}", '1') === '1';
    }

    /** Reads a setting from the DB (no cache — notify.php may be loaded from CLI) */
    private static function setting(PDO $pdo, string $key, string $default): string
    {
        // If global getSetting() exists (api.php), use it for caching
        if (function_exists('getSetting')) {
            return getSetting($pdo, $key, $default);
        }
        try {
            $s = $pdo->prepare("SELECT `value` FROM settings WHERE `key`=? LIMIT 1");
            $s->execute([$key]);
            $row = $s->fetch(PDO::FETCH_ASSOC);
            return $row ? (string)$row['value'] : $default;
        } catch (Throwable) {
            return $default;
        }
    }

    /** Reads the SMTP configuration from settings */
    private static function emailConfig(PDO $pdo): array
    {
        $keys = ['host','port','secure','user','pass'];
        $cfg  = [];
        foreach ($keys as $k) {
            $cfg[$k] = self::setting($pdo, "email_smtp_{$k}", $k === 'port' ? '587' : ($k === 'secure' ? 'tls' : ''));
        }
        $cfg['to']        = self::setting($pdo, 'email_to',          '');
        $cfg['from']      = self::setting($pdo, 'email_from',         $cfg['user'] ?? '');
        $cfg['from_name'] = self::setting($pdo, 'email_from_name',    'WakeLab');
        $cfg['wakelab_url'] = rtrim(self::setting($pdo, 'wakelab_url', ''), '/');
        return $cfg;
    }


    /** Test HTML for the UI "Test" button (requires $pdo to read wakelab_url) */
    public static function testEmailHtml(string $wakeLabUrl = ''): string
    {
        return self::emailHtml([
            'title' => '🔔 WakeLab — test',
            'body'  => 'Email notifications are working correctly.',
            'tag'   => 'test',
        ], $wakeLabUrl);
    }

    /** Construye el cuerpo HTML del email */
    private static function emailHtml(array $payload, string $wakeLabUrl = ''): string
    {
        $title     = htmlspecialchars($payload['title'] ?? 'WakeLab');
        $body      = htmlspecialchars($payload['body']  ?? '');
        $timestamp = date('d/m/Y H:i:s');

        $year  = date('Y');

        // Link solo si hay una URL base configurada
        $link = '';
        if ($wakeLabUrl !== '') {
            $href = htmlspecialchars($wakeLabUrl);
            $link = "<tr><td style='padding:10px 0 0'>
                       <a href='{$href}'
                          style='display:inline-block;padding:8px 18px;background:#238636;color:#fff;
                                 border-radius:6px;font-size:12px;font-weight:600;text-decoration:none'>
                         Open WakeLab →
                       </a>
                     </td></tr>";
        }

        return <<<HTML
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#0d1117;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#0d1117;padding:20px 16px">
    <tr><td align="center">
      <table width="100%" cellpadding="0" cellspacing="0" style="max-width:480px">

        <!-- Header -->
        <tr>
          <td style="padding:0 0 10px">
            <table width="100%" cellpadding="0" cellspacing="0">
              <tr>
                <td style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.1em;color:#484f58">
                  WakeLab
                </td>
                <td align="right" style="font-size:11px;color:#484f58">{$timestamp}</td>
              </tr>
            </table>
          </td>
        </tr>

        <!-- Card -->
        <tr>
          <td style="background:#161b22;border:1px solid #30363d;border-radius:10px;padding:18px 20px">
            <table width="100%" cellpadding="0" cellspacing="0">

              <!-- Title -->
              <tr>
                <td style="font-size:17px;font-weight:700;color:#e6edf3;padding-bottom:8px;
                           border-bottom:1px solid #21262d">
                  {$title}
                </td>
              </tr>

              <!-- Body -->
              <tr>
                <td style="padding:10px 0 0;font-size:13px;color:#8b949e;line-height:1.6">
                  {$body}
                </td>
              </tr>

              {$link}

            </table>
          </td>
        </tr>

        <!-- Footer -->
        <tr>
          <td style="padding:10px 0 0;text-align:center;font-size:11px;color:#484f58">
            WakeLab v1.0 &middot; Mariano Blanco &middot; {$year}
          </td>
        </tr>

      </table>
    </td></tr>
  </table>
</body>
</html>
HTML;
    }
}
