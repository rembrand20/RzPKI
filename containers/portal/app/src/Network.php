<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Netwerkscan: de agent zoekt TLS-diensten op het netwerk; hier worden de uitslagen bewaard,
 * gekoppeld aan uitgegeven certificaten en beoordeeld (verloop, keten, vertrouwen, naam).
 */
final class Network
{
    public const DEFAULT_PORTS = '443, 8443, 8006, 8007, 9443, 5001, 8080, 9090, 9898, 6868, 6969, 6791, 8920, 636, 853, 993, 995, 465';
    public const AUTO = ['' => 'Niet automatisch', 'daily' => 'Elke dag', 'weekly' => 'Elke week (maandag)'];
    public const TRUST = [
        'rzpki' => ['Vertrouwd (RzPKI)', 'p-ok'], 'public' => ['Vertrouwd (publiek)', 'p-ok'],
        'incomplete' => ['Keten onvolledig', 'p-warn'], 'selfsigned' => ['Zelfondertekend', 'p-err'],
        'untrusted' => ['Niet vertrouwd', 'p-err'], 'error' => ['Fout', 'p-err'],
    ];

    public static function migrate(string $ai, string $text): void
    {
        App::$db->exec("CREATE TABLE IF NOT EXISTS endpoints (id $ai, host VARCHAR(191) NOT NULL, port INT NOT NULL, ip VARCHAR(64),
            name VARCHAR(255), tls TINYINT DEFAULT 0, error $text, version VARCHAR(16), trust VARCHAR(16), trusted_by VARCHAR(64),
            name_ok TINYINT DEFAULT 0, problems $text, chain $text, leaf_pem $text, leaf_sha VARCHAR(64), serial_hex VARCHAR(80),
            cn VARCHAR(255), issuer_cn VARCHAR(255), not_after INT, first_seen INT, last_seen INT, changed_at INT,
            ignored TINYINT DEFAULT 0, note VARCHAR(255), UNIQUE (host, port))");
    }

    /** @return int[] */
    public static function ports(?string $s = null): array
    {
        $out = [];
        foreach (preg_split('/[\s,;]+/', $s ?? App::setting('scan_ports'), -1, PREG_SPLIT_NO_EMPTY) as $p) {
            if (ctype_digit($p) && (int)$p >= 1 && (int)$p <= 65535) {
                $out[(int)$p] = (int)$p;
            }
        }
        return array_values($out);
    }

    /** @return string[] */
    public static function targets(?string $s = null): array
    {
        $out = [];
        foreach (preg_split('/[\r\n,]+/', $s ?? App::setting('scan_targets')) as $l) {
            $l = trim(preg_replace('/#.*/', '', $l));
            if ($l !== '') {
                $out[] = $l;
            }
        }
        return array_values(array_unique($out));
    }

    /** Controle van een regel uit de doelenlijst ('' = goed). */
    public static function badTarget(string $t): string
    {
        $ip = '(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}';
        $host = '[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,62}))*';
        if (preg_match("~^$ip/(1[6-9]|2\d|3[0-2])$~", $t) || preg_match("~^$ip-(\d{1,3}|$ip)$~", $t)
            || preg_match("~^($ip|$host)(:\d{1,5})?$~", $t)) {
            return '';
        }
        return "Ongeldige regel: $t (gebruik een bereik zoals 192.168.2.0/24 of 192.168.2.10-50, een IP-adres, of een naam, eventueel met :poort)";
    }

    public static function start(string $by = 'system'): array
    {
        $targets = self::targets();
        if (!$targets) {
            throw new HttpError(400, 'Vul eerst in welke adressen of bereiken gescand moeten worden.');
        }
        $roots = [];
        if (App::setting('root_pem') !== '') {
            $roots[] = ['label' => 'RzPKI-root', 'pem' => App::setting('root_pem')];
        }
        if (App::setting('root_prev_pem') !== '') {
            $roots[] = ['label' => 'vorige root', 'pem' => App::setting('root_prev_pem')];
        }
        $res = App::agent()->call('scan/start', [
            'targets' => $targets, 'ports' => self::ports(), 'roots' => $roots,
            'intermediates' => array_values(array_filter([App::setting('ica_pem'), App::setting('ica_prev_pem'),
                ...array_map(fn($c) => (string)$c['cert_pem'], array_values(Cas::all(true)))])),
            'timeout_ms' => 800, 'workers' => 64,
        ], 30);
        App::saveSettings(['scan_started' => (string)time(), 'scan_running_id' => (string)($res['id'] ?? '')]);
        App::audit('network_scan', 'Gestart: ' . implode(', ', $targets) . ' · poorten ' . implode(',', self::ports()), $by);
        return $res;
    }

    /** Status van de agent; een klaar scan wordt meteen opgeslagen. */
    public static function status(): array
    {
        $st = App::agent()->call('scan/status', null, 20);
        if (empty($st['running']) && ($st['id'] ?? '') !== '' && $st['id'] !== App::setting('scan_imported')) {
            $full = App::agent()->call('scan/status?results=1', null, 60);
            $n = self::import($full);
            $st['imported'] = $n;
        }
        unset($st['results']);
        return $st;
    }

    public static function import(array $st): int
    {
        $id = (string)($st['id'] ?? '');
        if ($id === '' || $id === App::setting('scan_imported')) {
            return 0;
        }
        App::saveSettings(['scan_imported' => $id, 'scan_last' => (string)($st['finished'] ?? time())]);
        $results = $st['results'] ?? [];
        // IP-uitslag weglaten als hetzelfde apparaat ook onder zijn naam is gescand
        $named = [];
        foreach ($results as $r) {
            if (filter_var($r['host'], FILTER_VALIDATE_IP) === false && ($r['ip'] ?? '') !== '') {
                $named[$r['ip'] . ':' . $r['port']] = true;
            }
        }
        $now = time();
        $n = 0;
        $sel = App::$db->prepare('SELECT id, leaf_sha FROM endpoints WHERE host = ? AND port = ?');
        foreach ($results as $r) {
            if (filter_var($r['host'], FILTER_VALIDATE_IP) !== false && isset($named[$r['ip'] . ':' . $r['port']])) {
                continue;
            }
            $chain = $r['chain'] ?? [];
            $leaf = $chain[0] ?? null;
            $row = [
                'ip' => (string)($r['ip'] ?? ''), 'name' => (string)($r['name'] ?? ''), 'tls' => !empty($r['tls']) ? 1 : 0,
                'error' => (string)($r['error'] ?? ''), 'version' => (string)($r['version'] ?? ''),
                'trust' => $leaf ? (string)($r['trust'] ?? '') : 'error', 'trusted_by' => (string)($r['trusted_by'] ?? ''),
                'name_ok' => !empty($r['name_ok']) ? 1 : 0, 'problems' => json_encode($r['problems'] ?? [], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'chain' => json_encode($chain, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 'leaf_pem' => (string)($r['leaf_pem'] ?? ''),
                'leaf_sha' => $leaf['sha256'] ?? '', 'serial_hex' => $leaf ? ltrim((string)$leaf['serial'], '0') : '',
                'cn' => $leaf['cn'] ?? '', 'issuer_cn' => $leaf['issuer_cn'] ?? '', 'not_after' => $leaf['not_after'] ?? null, 'last_seen' => $now,
            ];
            $sel->execute([$r['host'], (int)$r['port']]);
            $old = $sel->fetch();
            if ($old) {
                $set = implode(', ', array_map(fn($k) => "$k = ?", array_keys($row)));
                $vals = array_values($row);
                if ($row['leaf_sha'] !== '' && $old['leaf_sha'] !== $row['leaf_sha']) {
                    $set .= ', changed_at = ?';
                    $vals[] = $now;
                }
                $vals[] = $old['id'];
                App::$db->prepare("UPDATE endpoints SET $set WHERE id = ?")->execute($vals);
            } else {
                $row += ['host' => $r['host'], 'port' => (int)$r['port'], 'first_seen' => $now, 'changed_at' => $now];
                $cols = implode(', ', array_keys($row));
                $q = implode(', ', array_fill(0, count($row), '?'));
                App::$db->prepare("INSERT INTO endpoints ($cols) VALUES ($q)")->execute(array_values($row));
            }
            $n++;
        }
        App::audit('network_scan', "Klaar: $n diensten gevonden (" . (int)($st['total'] ?? 0) . ' adressen/poorten bekeken)', 'system');
        return $n;
    }

    /**
     * Alle diensten, verrijkt: dagen tot verloop, gekoppeld certificaat, nieuwer certificaat beschikbaar,
     * ernst (ok/warn/err) en de lijst problemen in gewone taal.
     */
    public static function list(?array $certs = null): array
    {
        $certs ??= App::setting('ica_installed') === '1' ? Certs::all() : [];
        $bySerial = array_column($certs, null, 'serial_hex');
        $scanLast = (int)App::setting('scan_last');
        $out = [];
        foreach (App::$db->query('SELECT * FROM endpoints ORDER BY ignored, host, port')->fetchAll() as $e) {
            $e['problems'] = json_decode((string)$e['problems'], true) ?: [];
            $e['chain'] = json_decode((string)$e['chain'], true) ?: [];
            $e['days'] = $e['not_after'] !== null ? (int)floor(((int)$e['not_after'] - time()) / 86400) : null;
            $e['cert'] = $e['serial_hex'] !== '' ? ($bySerial[$e['serial_hex']] ?? null) : null;
            if ($e['cert'] && $e['cert']['status'] === 'revoked') {
                $e['problems'][] = 'Dit certificaat is ingetrokken in RzPKI.';
            }
            $e['newer'] = null;
            if ($e['cert']) {
                foreach ($certs as $c) {
                    if ($c['status'] === 'valid' && $c['cn'] === $e['cert']['cn'] && $c['san'] === $e['cert']['san']
                        && $c['not_after'] > $e['cert']['not_after'] + 86400) {
                        $e['newer'] = $c;
                        $e['problems'][] = 'Er is een nieuwer certificaat uitgegeven (verloopt ' . date('d-m-Y', $c['not_after']) . ') dat hier nog niet is geïnstalleerd.';
                        break;
                    }
                }
            }
            if ($e['trusted_by'] === 'vorige root') {
                $e['problems'][] = 'Valt nog onder de vorige root. Vervang het certificaat voordat je de rootwissel afrondt.';
            }
            if ($e['days'] !== null && $e['days'] >= 0 && $e['days'] < 30) {
                $e['problems'][] = 'Verloopt ' . ($e['days'] === 0 ? 'vandaag' : 'over ' . $e['days'] . ($e['days'] === 1 ? ' dag' : ' dagen')) . '.';
            }
            $e['stale'] = $scanLast > 0 && (int)$e['last_seen'] < $scanLast - 60;
            $sev = 'ok';
            if ($e['error'] !== '' || in_array($e['trust'], ['untrusted', 'selfsigned', 'error'], true) || ($e['days'] !== null && $e['days'] < 0)
                || (!$e['name_ok'] && $e['tls'] && $e['trust'] !== 'selfsigned') || ($e['cert'] && $e['cert']['status'] === 'revoked')) {
                $sev = 'err';
            } elseif ($e['problems']) {
                $sev = 'warn';
            }
            $e['sev'] = $sev;
            $out[] = $e;
        }
        return $out;
    }

    /** Snelle telling voor de zijbalk: diensten met een duidelijke fout. */
    public static function badgeCount(): int
    {
        try {
            $st = App::$db->prepare("SELECT COUNT(*) FROM endpoints WHERE ignored = 0 AND (error <> '' OR trust IN ('untrusted', 'selfsigned', 'error')
                OR (not_after IS NOT NULL AND not_after < ?) OR (tls = 1 AND name_ok = 0 AND trust <> 'selfsigned'))");
            $st->execute([time()]);
            return (int)$st->fetchColumn();
        } catch (\PDOException) {
            return 0;
        }
    }

    public static function summary(?array $list = null): array
    {
        $list ??= self::list();
        $act = array_filter($list, fn($e) => !$e['ignored']);
        return [
            'total' => count($act),
            'problems' => count(array_filter($act, fn($e) => $e['sev'] !== 'ok')),
            'errors' => count(array_filter($act, fn($e) => $e['sev'] === 'err')),
            'expiring' => count(array_filter($act, fn($e) => $e['days'] !== null && $e['days'] >= 0 && $e['days'] < 30)),
            'expired' => count(array_filter($act, fn($e) => $e['days'] !== null && $e['days'] < 0)),
            'untrusted' => count(array_filter($act, fn($e) => in_array($e['trust'], ['untrusted', 'selfsigned'], true))),
            'last' => (int)App::setting('scan_last'),
        ];
    }

    /** Elke 5 minuten (bin/cron.php): klaar scan opslaan, geplande scan starten. */
    public static function cron(): void
    {
        try {
            $st = self::status();
        } catch (\Throwable) {
            return;
        }
        $auto = App::setting('scan_auto');
        if ($auto === '' || !empty($st['running']) || !self::targets()) {
            return;
        }
        [$h, $m] = array_map('intval', explode(':', App::setting('scan_time') . ':0'));
        $due = mktime($h, $m, 0);
        if ($auto === 'weekly') {
            $due = strtotime('monday this week ' . sprintf('%02d:%02d', $h, $m));
        }
        if (time() >= $due && (int)App::setting('scan_started') < $due) {
            try {
                self::start();
            } catch (\Throwable $e) {
                App::audit('network_scan', 'Geplande scan niet gestart: ' . $e->getMessage(), 'system');
                App::saveSettings(['scan_started' => (string)time()]);
            }
        }
    }
}
