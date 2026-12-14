<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Installaties: apps waarop 'rzpki deploy' (de CLI) certificaten automatisch installeert en vernieuwt.
 * De CLI meldt na elke run de status via POST /api/v1/deployments; hier worden die bewaard en getoond.
 */
final class Deployments
{
    /** profiel => [titel, HTTPS-poort in de container (0 = zelfde als HTTP), formaat, uitleg] (gelijk aan cli/deploy_profiles.go) */
    public const PROFILES = [
        'sabnzbd' => ['SABnzbd', 9090, 'PEM', 'HTTP blijft op 8080 voor Sonarr/Radarr; HTTPS op 9090.'],
        'sonarr' => ['Sonarr', 9898, 'PFX', 'HTTP blijft open voor de andere apps; HTTPS op 9898.'],
        'radarr' => ['Radarr', 9898, 'PFX', 'HTTP blijft open voor de andere apps; HTTPS op 9898.'],
        'lidarr' => ['Lidarr', 6868, 'PFX', 'HTTP blijft open voor de andere apps; HTTPS op 6868.'],
        'readarr' => ['Readarr', 6868, 'PFX', 'HTTP blijft open voor de andere apps; HTTPS op 6868.'],
        'prowlarr' => ['Prowlarr', 6969, 'PFX', 'HTTP blijft open voor de andere apps; HTTPS op 6969.'],
        'whisparr' => ['Whisparr', 9898, 'PFX', 'HTTP blijft open voor de andere apps; HTTPS op 9898.'],
        'qbittorrent' => ['qBittorrent', 0, 'PEM', 'HTTPS vervangt HTTP op dezelfde poort: zet in Sonarr/Radarr bij de download client "Use SSL" aan.'],
        'nzbget' => ['NZBGet', 6791, 'PEM', 'HTTP blijft op 6789; HTTPS op 6791.'],
        'jellyfin' => ['Jellyfin', 8920, 'PFX', 'HTTP blijft op 8096; HTTPS op 8920.'],
        'tautulli' => ['Tautulli', 0, 'PEM', 'HTTPS vervangt HTTP op dezelfde poort (8181).'],
        'pem' => ['Ander programma (PEM-bestanden)', 0, 'PEM', 'Alleen bestanden in een map; daarna de container herstarten of een eigen commando (--reload).'],
        'pfx' => ['Ander programma (PFX)', 0, 'PFX', 'Alleen een PFX-bestand in een map; daarna herstarten of --reload.'],
    ];
    /** Apps zonder eigen HTTPS: reverse proxy ervoor. */
    public const NO_TLS = ['bazarr' => 'Bazarr', 'overseerr' => 'Overseerr', 'jellyseerr' => 'Jellyseerr'];
    public const STATUS = ['ok' => ['In orde', 'p-ok'], 'warning' => ['Waarschuwing', 'p-warn'], 'pending' => ['Wacht op goedkeuring', 'p-warn'],
        'error' => ['Fout', 'p-err'], 'stale' => ['Meldt zich niet meer', 'p-warn']];
    /** Na zoveel dagen zonder melding draait de timer waarschijnlijk niet meer. */
    public const STALE_DAYS = 3;

    public static function migrate(string $ai, string $text): void
    {
        App::$db->exec("CREATE TABLE IF NOT EXISTS deployments (id $ai, username VARCHAR(32) NOT NULL, host VARCHAR(64) NOT NULL,
            name VARCHAR(64) NOT NULL, profile VARCHAR(16), container VARCHAR(128), cn VARCHAR(255), sans $text, request_id INT,
            pending INT, serial_hex VARCHAR(80), not_after INT, status VARCHAR(16), message $text, verify VARCHAR(255),
            https_port INT, version VARCHAR(32), first_seen INT, last_seen INT, UNIQUE (username, host, name))");
    }

    /** Statusmelding van de CLI opslaan (of verwijderen bij status 'removed'). */
    public static function report(array $u, array $b): array
    {
        $str = fn(string $k, int $max) => mb_substr(trim((string)($b[$k] ?? '')), 0, $max);
        $name = $str('name', 64);
        $host = $str('host', 64);
        if (!preg_match('/^[A-Za-z0-9._-]{1,64}$/', $name) || !preg_match('/^[A-Za-z0-9._-]{1,64}$/', $host)) {
            throw new HttpError(400, 'Ongeldige naam of host');
        }
        $status = $str('status', 16);
        if ($status === 'removed') {
            App::$db->prepare('DELETE FROM deployments WHERE username = ? AND host = ? AND name = ?')->execute([$u['username'], $host, $name]);
            App::audit('deploy_removed', "$name op $host");
            return ['removed' => true];
        }
        if (!isset(self::STATUS[$status]) || $status === 'stale') {
            $status = 'error';
        }
        $sans = array_values(array_filter(array_map(fn($s) => mb_substr((string)$s, 0, 255), (array)($b['sans'] ?? [])), 'strlen'));
        $serial = strtolower($str('serial', 80));
        if (!preg_match('/^[0-9a-f]*$/', $serial)) {
            $serial = '';
        }
        $row = [$str('profile', 16), $str('container', 128), strtolower($str('cn', 255)), json_encode(array_slice($sans, 0, 50)),
            (int)($b['request_id'] ?? 0) ?: null, (int)($b['pending'] ?? 0) ?: null, $serial, (int)($b['not_after'] ?? 0) ?: null,
            $status, $str('message', 1000), $str('verify', 255), (int)($b['https_port'] ?? 0) ?: null, $str('version', 32), time()];
        $st = App::$db->prepare('SELECT id, status FROM deployments WHERE username = ? AND host = ? AND name = ?');
        $st->execute([$u['username'], $host, $name]);
        $old = $st->fetch();
        if ($old) {
            App::$db->prepare('UPDATE deployments SET profile = ?, container = ?, cn = ?, sans = ?, request_id = ?, pending = ?, serial_hex = ?,
                not_after = ?, status = ?, message = ?, verify = ?, https_port = ?, version = ?, last_seen = ? WHERE id = ?')
                ->execute([...$row, $old['id']]);
            if ($old['status'] !== $status && ($status === 'error' || $old['status'] === 'error')) {
                App::audit('deploy_' . ($status === 'error' ? 'failed' : 'recovered'), "$name op $host: " . $str('message', 200));
            }
            return ['id' => (int)$old['id']];
        }
        App::$db->prepare('INSERT INTO deployments (profile, container, cn, sans, request_id, pending, serial_hex, not_after, status, message,
            verify, https_port, version, last_seen, username, host, name, first_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([...$row, $u['username'], $host, $name, time()]);
        App::audit('deploy_added', "$name op $host ({$row[0]}, {$row[2]})");
        return ['id' => (int)App::$db->lastInsertId()];
    }

    private static function shape(array $d): array
    {
        $d['sans'] = json_decode((string)$d['sans'], true) ?: [];
        $d['state'] = $d['status'];
        if ((int)$d['last_seen'] < time() - self::STALE_DAYS * 86400) {
            $d['state'] = 'stale';
        }
        $d['days'] = $d['not_after'] ? (int)floor(((int)$d['not_after'] - time()) / 86400) : null;
        $d['title'] = self::PROFILES[$d['profile']][0] ?? $d['profile'];
        return $d;
    }

    /** Alle installaties (beheerder) of die van één gebruiker. */
    public static function all(?string $user = null): array
    {
        if ($user === null) {
            $rows = App::$db->query('SELECT * FROM deployments ORDER BY host, name')->fetchAll();
        } else {
            $st = App::$db->prepare('SELECT * FROM deployments WHERE username = ? ORDER BY host, name');
            $st->execute([$user]);
            $rows = $st->fetchAll();
        }
        return array_map([self::class, 'shape'], $rows);
    }

    public static function get(int $id): ?array
    {
        $st = App::$db->prepare('SELECT * FROM deployments WHERE id = ?');
        $st->execute([$id]);
        return ($r = $st->fetch()) ? self::shape($r) : null;
    }

    /** Installaties die bij een aanvraag of een certificaat (serial) horen. */
    public static function forRequest(int $reqId, string $serial = ''): array
    {
        $st = App::$db->prepare('SELECT * FROM deployments WHERE request_id = ? OR pending = ? OR (serial_hex <> \'\' AND serial_hex = ?)');
        $st->execute([$reqId, $reqId, $serial]);
        return array_map([self::class, 'shape'], $st->fetchAll());
    }

    public static function forSerial(string $serial): array
    {
        $st = App::$db->prepare('SELECT * FROM deployments WHERE serial_hex = ?');
        $st->execute([strtolower($serial)]);
        return array_map([self::class, 'shape'], $st->fetchAll());
    }

    /** Installatie die een gescande dienst beheert: zelfde naam, en dezelfde poort als die bij de controle bekend was. */
    public static function forEndpoint(array $e, array $all): ?array
    {
        foreach ($all as $d) {
            $names = array_merge([$d['cn']], $d['sans']);
            if (!in_array(strtolower((string)$e['host']), $names, true) && !in_array(strtolower((string)$e['name']), $names, true)) {
                continue;
            }
            if (!preg_match('/:(\d+)$/', (string)$d['verify'], $m) || (int)$m[1] === (int)$e['port']) {
                return $d;
            }
        }
        return null;
    }

    /** Waarschijnlijk profiel bij een gevonden poort. */
    public static function guessByPort(int $port): string
    {
        return [9090 => 'sabnzbd', 9898 => 'sonarr', 6868 => 'lidarr', 6969 => 'prowlarr', 6791 => 'nzbget', 8920 => 'jellyfin',
            8181 => 'tautulli'][$port] ?? '';
    }

    /** Het 'rzpki deploy add'-commando uit de velden van de commando-bouwer. */
    public static function command(array $f): string
    {
        $q = fn(string $s) => preg_match('/^[A-Za-z0-9@%+=:,.\/_-]+$/', $s) ? $s : "'" . str_replace("'", "'\\''", $s) . "'";
        $name = $f['name'] !== '' ? $f['name'] : ($f['container'] !== '' ? $f['container'] : $f['profile']);
        $c = ['rzpki deploy add', $q($name), '--profile', $q($f['profile'])];
        if ($f['container'] !== '') {
            array_push($c, '--container', $q($f['container']));
        }
        array_push($c, '--cn', $q($f['cn'] !== '' ? $f['cn'] : 'NAAM.thuis.lan'));
        if ($f['sans'] !== '') {
            array_push($c, '--san', $q($f['sans']));
        }
        if ($f['template'] !== '' && $f['template'] !== 'web') {
            array_push($c, '--template', $q($f['template']));
        }
        if ($f['dir'] !== '' || $f['container'] === '') {
            array_push($c, '--dir', $q($f['dir'] !== '' ? $f['dir'] : '/pad/naar/map'));
        }
        if ($f['port'] !== '' && ctype_digit($f['port'])) {
            array_push($c, '--https-port', $f['port']);
        }
        if ($f['verify'] !== '') {
            array_push($c, '--verify', $q($f['verify']));
        }
        return implode(' ', $c);
    }

    /** Meldingen voor dashboard/HA. */
    public static function counts(): array
    {
        $all = self::all();
        return ['total' => count($all),
            'errors' => count(array_filter($all, fn($d) => $d['state'] === 'error')),
            'stale' => count(array_filter($all, fn($d) => $d['state'] === 'stale')),
            'error_names' => array_values(array_map(fn($d) => "{$d['name']} op {$d['host']}", array_filter($all, fn($d) => $d['state'] === 'error')))];
    }
}
