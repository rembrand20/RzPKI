<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Updates en backups. Het portal zet opdrachten klaar via de agent; rzpki-ops (root op de host)
 * voert ze uit. Terugzetten doet de agent zelf, met de herstelcode die alleen in het geheugen bestaat.
 */
final class Ops
{
    public const TARGETS = ['none' => 'Alleen op deze server', 'dir' => 'Map op de server (bijv. een NFS/SMB-koppeling uit fstab)',
        'smb' => 'SMB/CIFS-share (Windows, TrueNAS, Synology)', 'nfs' => 'NFS-export', 'sftp' => 'SFTP (SSH)'];
    public const WEEKDAYS = [1 => 'maandag', 2 => 'dinsdag', 3 => 'woensdag', 4 => 'donderdag', 5 => 'vrijdag', 6 => 'zaterdag', 7 => 'zondag'];
    public const OPS = ['update' => 'Update', 'check' => 'Zoeken naar updates', 'backup' => 'Backup', 'list-remote' => 'Doellocatie bekijken',
        'fetch' => 'Backup ophalen', 'test-target' => 'Doellocatie testen'];
    public const STATES = ['running' => ['bezig', 'p-warn'], 'ok' => ['gelukt', 'p-ok'], 'failed' => ['mislukt', 'p-err'],
        'rolled_back' => ['teruggezet', 'p-err']];

    private static ?array $status = null;

    public static function status(bool $fresh = false, string $log = ''): array
    {
        if (self::$status === null || $fresh || $log !== '') {
            try {
                self::$status = App::agent()->call('ops/status' . ($log !== '' ? '?log=' . rawurlencode($log) : ''), null, 10);
            } catch (\Throwable $e) {
                self::$status = ['installed' => false, 'error' => $e->getMessage(), 'status' => [], 'version' => [], 'remote' => [], 'history' => []];
            }
        }
        return self::$status;
    }

    public static function request(string $op, array $args = []): string
    {
        $u = App::user();
        $r = App::agent()->call('ops/request', ['op' => $op, 'by' => $u['username'] ?? ''] + $args, 15);
        App::audit('ops_' . str_replace('-', '_', $op), json_encode($args, JSON_UNESCAPED_SLASHES));
        self::$status = null;
        return (string)$r['id'];
    }

    public const CHANNELS = ['releases' => 'Releases (aanbevolen)', 'main' => 'Main (nieuwste versie)'];

    public static function channel(): string
    {
        return App::setting('update_channel') === 'main' ? 'main' : 'releases';
    }

    /** Leesbare naam van een versie uit version.json: v1.2.0, of "main @ abc1234" */
    public static function label(array $v): string
    {
        return (string)(($v['latest_label'] ?? '') ?: ($v['latest'] ?? ''));
    }

    public static function target(): array
    {
        $t = json_decode(App::setting('backup_target'), true);
        return (is_array($t) ? $t : []) + ['type' => 'none', 'path' => '', 'host' => '', 'share' => '', 'port' => 0, 'user' => '',
            'pass' => '', 'domain' => '', 'remote_dir' => ''];
    }

    /** Schrijft planning en doellocatie naar de host (ops.json), waar rzpki-ops ze leest. */
    public static function syncConfig(): void
    {
        $s = App::settings();
        $t = self::target();
        $t['pass'] = App::unseal((string)$t['pass']);
        $t['port'] = (int)$t['port'];
        App::agent()->call('ops/config', [
            'tz' => getenv('TZ') ?: 'Europe/Amsterdam',
            'update' => ['auto' => $s['update_auto'] === '1', 'time' => $s['update_time'], 'channel' => self::channel()],
            'backup' => ['auto' => $s['backup_auto'] === '1', 'time' => $s['backup_time'], 'freq' => $s['backup_freq'],
                'weekday' => (int)$s['backup_weekday'], 'type' => $s['backup_type'], 'keep' => (int)$s['backup_keep'],
                'keep_local' => (int)($s['backup_keep_local'] ?? 3)],
            'target' => $t,
        ], 15);
    }

    /** Bevestiging voor ingrijpende acties: wachtwoord, plus de code uit de app als die aan staat. */
    public static function confirm(array $u): void
    {
        if (!password_verify((string)($_POST['confirm_password'] ?? ''), $u['pwhash'])) {
            App::audit('confirm_failed', 'wachtwoord');
            throw new HttpError(403, 'Wachtwoord klopt niet; er is niets gedaan.');
        }
        if (Mfa::status($u['username'])['totp'] && !Mfa::checkTotp($u['username'], preg_replace('/\D/', '', (string)($_POST['confirm_totp'] ?? '')))) {
            App::audit('confirm_failed', 'totp');
            throw new HttpError(403, 'De code uit je authenticator-app klopt niet; er is niets gedaan.');
        }
    }

    public static function maintenanceFile(): string
    {
        return dirname(getenv('AGENT_SOCKET') ?: '/run/rzpki/agent.sock') . '/maintenance';
    }

    /** @return array|null info als er onderhoud (update of herstel) bezig is */
    public static function maintenance(): ?array
    {
        $f = self::maintenanceFile();
        if (!is_file($f) || filemtime($f) < time() - 3 * 3600) {
            return null;
        }
        $j = json_decode((string)@file_get_contents($f), true);
        return is_array($j) ? $j : ['kind' => 'ops', 'title' => 'Onderhoud'];
    }

    // ------------------------------------------------------------ meldingen (bin/cron.php, elke 5 minuten)
    public static function cron(): void
    {
        $st = self::status(true);
        if (empty($st['installed'])) {
            return;
        }
        $admins = Mailer::roleMails();
        $v = $st['version'] ?? [];
        if (!empty($v['available']) && ($v['latest'] ?? '') !== App::setting('update_mailed')) {
            App::saveSettings(['update_mailed' => (string)$v['latest']]);
            $auto = App::setting('update_auto') === '1';
            $lines = array_map(fn($c) => '- ' . $c['subject'], array_slice($v['changes'] ?? [], 0, 25));
            $lbl = self::label($v);
            Mailer::notify('notify_system', $admins, 'Nieuwe versie beschikbaar: ' . $lbl,
                'Er is een nieuwe versie van ' . Brand::NAME . " beschikbaar: $lbl (nu: {$v['current']}).\n\n"
                . ($lines ? "Wijzigingen:\n" . implode("\n", $lines) . "\n\n" : '')
                . ($auto ? 'De update wordt automatisch geïnstalleerd om ' . App::setting('update_time') . '.' : 'Bijwerken: ' . Mailer::link('/updates')));
        }
        $last = (int)App::setting('ops_mailed');
        $newest = $last;
        foreach (array_reverse($st['history'] ?? []) as $h) {
            $at = (int)($h['at'] ?? 0);
            if ($at <= $last) {
                continue;
            }
            $newest = max($newest, $at);
            if ($last === 0) {
                continue; // eerste keer: niets uit het verleden mailen
            }
            $state = $h['state'] ?? '';
            $op = $h['op'] ?? '';
            if ($state === 'ok' && $op !== 'update') {
                continue; // geslaagde backups niet elke dag mailen
            }
            if (!in_array($op, ['update', 'backup', 'fetch'], true)) {
                continue;
            }
            $what = self::OPS[$op] ?? $op;
            Mailer::notify('notify_system', $admins, "$what " . (self::STATES[$state][0] ?? $state) . ': ' . mb_substr((string)($h['msg'] ?? ''), 0, 80),
                ($h['msg'] ?? '') . "\n\nGestart: " . fmt_ts((int)($h['started'] ?? 0)) . ($h['by'] ? " door {$h['by']}" : '')
                . "\nDetails en log: " . Mailer::link($op === 'update' ? '/updates' : '/backup'));
        }
        if ($newest !== $last || $last === 0) {
            App::saveSettings(['ops_mailed' => (string)max($newest, time() - 60)]);
        }
    }
}
