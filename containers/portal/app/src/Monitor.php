<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Bewaking: verloopwaarschuwingen (certificaten, root-CRL, CA's, netwerk), weekoverzicht,
 * één statusoverzicht voor dashboard, API en Home Assistant, en het bijwerken van Home Assistant.
 */
final class Monitor
{
    public static function migrate(string $ai, string $text): void
    {
        App::$db->exec('CREATE TABLE IF NOT EXISTS notices (k VARCHAR(191) PRIMARY KEY, sent_at INT)');
    }

    private static function sent(string $k): bool
    {
        $st = App::$db->prepare('SELECT 1 FROM notices WHERE k = ?');
        $st->execute([$k]);
        return (bool)$st->fetchColumn();
    }

    private static function mark(string $k): void
    {
        try {
            App::$db->prepare('INSERT INTO notices (k, sent_at) VALUES (?, ?)')->execute([$k, time()]);
        } catch (\PDOException) {
            // al gemarkeerd
        }
    }

    /** Kleinste drempel waar we nu onder zitten (null = nog niets te melden). */
    private static function stage(int $days, array $thresholds): ?int
    {
        sort($thresholds);
        foreach ($thresholds as $t) {
            if ($days <= $t) {
                return $t;
            }
        }
        return null;
    }

    private static function when(int $days): string
    {
        return $days < 0 ? 'is verlopen' : ($days === 0 ? 'verloopt vandaag' : ($days === 1 ? 'verloopt morgen' : "verloopt over $days dagen"));
    }

    private static function isAcme(array $c): bool
    {
        return stripos((string)$c['provisioner'], 'acme') !== false;
    }

    /** Is er een nieuwer, geldig certificaat met dezelfde namen (dus al vernieuwd)? */
    public static function renewed(array $c, array $certs): bool
    {
        foreach ($certs as $o) {
            if ($o['status'] === 'valid' && $o['cn'] === $c['cn'] && $o['san'] === $c['san'] && $o['not_after'] > $c['not_after'] + 86400) {
                return true;
            }
        }
        return false;
    }

    /** Waar dit certificaat volgens de laatste netwerkscan draait. */
    public static function installedAt(string $serialHex): array
    {
        $st = App::$db->prepare('SELECT host, port FROM endpoints WHERE serial_hex = ?');
        $st->execute([$serialHex]);
        return array_map(fn($r) => $r['host'] . ':' . $r['port'], $st->fetchAll());
    }

    public const TIMELINE = [
        'request_created' => 'Aangevraagd', 'request_approved' => 'Goedgekeurd en uitgegeven', 'request_rejected' => 'Afgewezen',
        'request_canceled' => 'Geannuleerd', 'request_renewed' => 'Vernieuwd', 'cert_downloaded' => 'Gedownload (certificaat)',
        'key_downloaded' => 'Gedownload met privésleutel', 'key_deleted' => 'Privésleutel gewist', 'key_purged' => 'Privésleutel opgeruimd',
        'cert_revoked' => 'Ingetrokken', 'key_unlock_failed' => 'Sleutel ontgrendelen mislukt',
    ];

    /** Gebeurtenissen rond een aanvraag en/of certificaat uit de auditlog, oudste eerst. */
    public static function timeline(?int $reqId, ?string $serial): array
    {
        $where = [];
        $args = [];
        if ($reqId) {
            foreach (["#$reqId", "#$reqId %", "#$reqId (%", "% → #$reqId %"] as $pat) {
                $where[] = 'detail LIKE ?';
                $args[] = $pat;
            }
        }
        if ($serial) {
            $where[] = 'detail LIKE ?';
            $args[] = '%' . $serial . '%';
        }
        if (!$where) {
            return [];
        }
        $in = implode(',', array_map(fn($a) => App::$db->quote($a), array_keys(self::TIMELINE)));
        $st = App::$db->prepare("SELECT ts, username, action, detail FROM audit WHERE action IN ($in) AND (" . implode(' OR ', $where) . ') ORDER BY id LIMIT 200');
        $st->execute($args);
        $out = [];
        foreach ($st->fetchAll() as $a) {
            $label = self::TIMELINE[$a['action']];
            $extra = '';
            if ($a['action'] === 'request_renewed') {
                if (preg_match('/^#(\d+) → #(\d+) \((\w+)\)/', (string)$a['detail'], $m)) {
                    $label = (int)$m[1] === $reqId ? "Vernieuwd als aanvraag #{$m[2]}" : "Vernieuwing van aanvraag #{$m[1]}";
                    $extra = $m[3] === 'reuse' ? 'zelfde sleutel' : 'nieuwe sleutel';
                }
            } elseif ($a['action'] === 'cert_revoked') {
                $extra = trim((string)preg_replace('/^.*?[0-9a-f]{16,}\s*/', '', (string)$a['detail']));
            } elseif ($a['action'] === 'key_downloaded' || $a['action'] === 'cert_downloaded') {
                $extra = preg_match('/\(([^)]*)\)/', (string)$a['detail'], $m) ? $m[1] : '';
            } elseif ($a['action'] === 'request_rejected') {
                $extra = trim((string)preg_replace('/^#\d+\s+\S+\s*/', '', (string)$a['detail']));
            }
            $out[] = ['ts' => $a['ts'], 'username' => (string)$a['username'] === 'system' ? '' : (string)$a['username'], 'label' => $label, 'extra' => $extra];
        }
        return $out;
    }

    /** Aanvragen die een vernieuwing van deze aanvraag zijn. */
    public static function renewals(int $reqId): array
    {
        $st = App::$db->prepare('SELECT id, status FROM requests WHERE note LIKE ? ORDER BY id');
        $st->execute(["Vernieuwing van #$reqId %"]);
        return $st->fetchAll();
    }

    // ------------------------------------------------------------ verloopwaarschuwingen
    public static function expiryCron(): void
    {
        if (App::setting('ica_installed') !== '1') {
            return;
        }
        $certs = Certs::all();
        $warn = Templates::warnBySerial();
        $req = [];
        foreach (App::$db->query("SELECT id, serial_hex, requester FROM requests WHERE serial_hex IS NOT NULL AND serial_hex <> ''") as $r) {
            $req[$r['serial_hex']] = $r;
        }
        $admins = Mailer::roleMails();
        foreach ($certs as $c) {
            if ($c['status'] !== 'valid') {
                continue;
            }
            $days = (int)floor(($c['not_after'] - time()) / 86400);
            $w = max(1, $warn[$c['serial_hex']] ?? 30);
            // ACME vernieuwt zelf; alleen melden als dat kennelijk niet lukt
            $th = self::isAcme($c) ? [7, 1] : array_values(array_unique(array_filter([$w, 14, 7, 1], fn($t) => $t <= $w)));
            $t = self::stage($days, $th);
            if ($t === null || self::renewed($c, $certs)) {
                continue;
            }
            $k = "cert:{$c['serial_hex']}:$t";
            if (self::sent($k)) {
                continue;
            }
            self::mark($k);
            $r = $req[$c['serial_hex']] ?? null;
            $to = array_merge($admins, $r ? Mailer::userMail($r['requester']) : []);
            $where = self::installedAt($c['serial_hex']);
            $body = "Het certificaat {$c['cn']} " . self::when($days) . ' (' . date('d-m-Y H:i', $c['not_after']) . ").\n\n"
                . 'Namen: ' . ($c['san'] ?: $c['cn']) . "\nBron: " . ($c['provisioner'] ?: '-') . "\nSerienummer: {$c['serial_hex']}\n"
                . ($where ? 'In gebruik op (laatste netwerkscan): ' . implode(', ', $where) . "\n" : '')
                . "\n" . ($r ? 'Vernieuwen met één klik: ' . Mailer::link('/requests/' . $r['id']) . "\n" : '')
                . (self::isAcme($c) ? "Dit is een ACME-certificaat. Normaal vernieuwt de client het zelf; controleer de ACME-client op het apparaat.\n" : '')
                . 'Details: ' . Mailer::link('/certs/' . $c['serial_hex']);
            Mailer::notify('notify_expiry', $to, "Certificaat {$c['cn']} " . self::when($days), $body);
        }

        // root-CRL
        $crl = Pki::rootCrlInfo();
        if ($crl && $crl['next']) {
            $t = self::stage((int)$crl['days'], [30, 14, 7, 3, 1]);
            $k = 'crl:' . App::setting('root_gen') . ':' . $crl['next'] . ':' . $t;
            if ($t !== null && !self::sent($k)) {
                self::mark($k);
                Mailer::notify('notify_expiry', $admins, 'Root-CRL ' . self::when((int)$crl['days']),
                    'De CRL van de root CA ' . self::when((int)$crl['days']) . ' (' . date('d-m-Y H:i', $crl['next']) . ").\n\n"
                    . "Als hij verloopt, kunnen programma's die de intrekkingslijst controleren alle certificaten van deze PKI weigeren.\n"
                    . 'Vernieuwen: zet de root kort aan via ' . Mailer::link('/pki') . ' en kies Root-CRL vernieuwen.');
            }
        }
        // CA-certificaten zelf
        $caPems = ['ica_pem' => ['De intermediate CA', App::setting('ica_pem')], 'root_pem' => ['De root CA', App::setting('root_pem')]];
        foreach (Cas::all(true) as $slug => $ca) {
            if ($slug !== '') {
                $caPems["ica_$slug"] = ["Intermediate {$ca['name']}", (string)$ca['cert_pem']];
            }
        }
        foreach ($caPems as $set => [$label, $pem]) {
            if ($pem === '' || !($x = @openssl_x509_parse($pem))) {
                continue;
            }
            $days = (int)floor(($x['validTo_time_t'] - time()) / 86400);
            $t = self::stage($days, [365, 180, 90, 30, 7]);
            $k = "ca:$set:" . substr((string)openssl_x509_fingerprint($pem, 'sha256'), 0, 16) . ":$t";
            if ($t !== null && !self::sent($k)) {
                self::mark($k);
                Mailer::notify('notify_expiry', $admins, "$label " . self::when($days),
                    "$label ({$x['subject']['CN']}) " . self::when($days) . ' (' . date('d-m-Y', $x['validTo_time_t']) . ").\n\n"
                    . 'Alle certificaten die eronder vallen, worden dan ongeldig. Plan op tijd een vervanging. ' . Mailer::link('/pki'));
            }
        }
        // certificaten op het netwerk die niet door deze PKI zijn uitgegeven (bijv. publieke of apparaatcertificaten)
        $bySerial = array_column($certs, null, 'serial_hex');
        foreach (App::$db->query('SELECT id, host, port, cn, issuer_cn, serial_hex, leaf_sha, not_after FROM endpoints WHERE ignored = 0 AND not_after IS NOT NULL') as $e) {
            if ($e['serial_hex'] !== '' && isset($bySerial[$e['serial_hex']])) {
                continue; // valt onder de meldingen hierboven
            }
            $days = (int)floor(((int)$e['not_after'] - time()) / 86400);
            $t = self::stage($days, [30, 14, 7, 1]);
            if ($t === null || $days < -7) {
                continue;
            }
            $k = "ep:{$e['id']}:" . substr((string)$e['leaf_sha'], 0, 16) . ":$t";
            if (self::sent($k)) {
                continue;
            }
            self::mark($k);
            Mailer::notify('notify_expiry', $admins, "Certificaat op {$e['host']}:{$e['port']} " . self::when($days),
                "Het certificaat op {$e['host']}:{$e['port']} ({$e['cn']}, uitgegeven door {$e['issuer_cn']}) " . self::when($days)
                . ' (' . date('d-m-Y', (int)$e['not_after']) . ").\n\nDit certificaat komt niet van " . Brand::NAME . '. Vraag er hier een aan of vernieuw het op het apparaat zelf.'
                . "\n\n" . Mailer::link('/network'));
        }
    }

    /** Na een scan: problemen mailen als de lijst veranderd is sinds de vorige mail. */
    public static function networkCron(): void
    {
        $last = (int)App::setting('scan_last');
        if ($last === 0 || (int)App::setting('scan_mailed_at') >= $last) {
            return;
        }
        $list = array_filter(Network::list(), fn($e) => !$e['ignored'] && $e['sev'] !== 'ok' && !$e['stale']);
        $sig = hash('sha256', implode('|', array_map(fn($e) => "{$e['host']}:{$e['port']}:{$e['leaf_sha']}:{$e['sev']}:" . implode(';', $e['problems']) . $e['error'], $list)));
        $prev = App::setting('scan_mailed');
        App::saveSettings(['scan_mailed_at' => (string)$last, 'scan_mailed' => $sig]);
        if ($sig === $prev || !$list) {
            return;
        }
        $lines = [];
        foreach ($list as $e) {
            $lines[] = "- {$e['host']}:{$e['port']}" . ($e['cn'] !== '' ? " ({$e['cn']})" : '') . ': '
                . ($e['error'] !== '' ? $e['error'] : implode(' ', $e['problems']));
        }
        Mailer::notify('notify_network', Mailer::roleMails(), 'Netwerkscan: ' . count($list) . (count($list) === 1 ? ' dienst' : ' diensten') . ' met een probleem',
            "De netwerkscan van " . date('d-m-Y H:i', $last) . " vond:\n\n" . implode("\n", $lines)
            . "\n\nJe krijgt deze mail opnieuw als er iets verandert. Een dienst negeren kan op " . Mailer::link('/network'));
    }

    /** Weekoverzicht op maandag vanaf 08:00 naar de beheerders. */
    public static function weeklyCron(bool $force = false): void
    {
        if (!$force && ((int)date('N') !== 1 || (int)date('G') < 8)) {
            return;
        }
        $k = 'weekly:' . date('o-W');
        if (self::sent($k) || App::setting('notify_weekly') !== '1' || !Mailer::configured()) {
            return;
        }
        self::mark($k);
        $st = self::status();
        $l = ["Weekoverzicht van " . Brand::NAME . ' (' . date('d-m-Y') . ")\n"];
        $l[] = "Certificaten: {$st['certs']['valid']} geldig, {$st['certs']['expiring_30']} verlopen binnen 30 dagen.";
        foreach ($st['certs']['expiring'] as $c) {
            $l[] = "  - {$c['cn']}: " . self::when($c['days']) . " ({$c['date']})";
        }
        if ($st['network']['last']) {
            $l[] = "\nNetwerk: {$st['network']['total']} diensten, {$st['network']['problems']} met een probleem (laatste scan " . date('d-m-Y H:i', $st['network']['last']) . ').';
            foreach (array_slice(array_filter(Network::list(), fn($e) => !$e['ignored'] && $e['sev'] !== 'ok'), 0, 20) as $e) {
                $l[] = "  - {$e['host']}:{$e['port']}: " . ($e['error'] !== '' ? $e['error'] : implode(' ', $e['problems']));
            }
        }
        $l[] = '';
        if ($st['crl']['days'] !== null) {
            $l[] = 'Root-CRL: ' . self::when($st['crl']['days']) . '.';
        }
        $l[] = 'Wachten op goedkeuring: ' . $st['pending'] . '.';
        $l[] = 'Laatste geslaagde backup: ' . ($st['backup']['last_ok'] ? date('d-m-Y H:i', $st['backup']['last_ok']) . " ({$st['backup']['age_days']} dagen geleden)" : 'geen') . '.';
        if ($st['update']['available']) {
            $l[] = "Update beschikbaar: {$st['update']['latest']} (nu {$st['update']['current']}).";
        }
        $l[] = "\n" . Mailer::link('/');
        Mailer::notify('notify_weekly', Mailer::roleMails(), 'Weekoverzicht ' . Brand::NAME, implode("\n", $l));
    }

    // ------------------------------------------------------------ status (dashboard, API, Home Assistant)
    public static function status(): array
    {
        $certs = App::setting('ica_installed') === '1' ? Certs::all() : [];
        $valid = array_filter($certs, fn($c) => $c['status'] === 'valid' && !self::renewed($c, $certs));
        $exp = array_filter($valid, fn($c) => $c['not_after'] - time() < 30 * 86400);
        usort($exp, fn($a, $b) => $a['not_after'] <=> $b['not_after']);
        $crl = Pki::rootCrlInfo();
        $days = fn(string $set) => ($x = @openssl_x509_parse(App::setting($set))) ? (int)floor(($x['validTo_time_t'] - time()) / 86400) : null;
        $agent = App::agent()->status();
        $ops = Ops::status();
        $lastOk = 0;
        $lastState = '';
        foreach ($ops['history'] ?? [] as $h) { // nieuwste eerst
            if (($h['op'] ?? '') !== 'backup') {
                continue;
            }
            $lastState = $lastState ?: (string)($h['state'] ?? '');
            if (($h['state'] ?? '') === 'ok') {
                $lastOk = max($lastOk, (int)($h['at'] ?? 0));
            }
        }
        $net = Network::summary();
        $dep = Deployments::counts();
        $next = $exp ? reset($exp) : null;
        if (!$next && $valid) {
            $v = $valid;
            usort($v, fn($a, $b) => $a['not_after'] <=> $b['not_after']);
            $next = $v[0];
        }
        $s = [
            'certs' => [
                'valid' => count($valid),
                'expiring_30' => count($exp),
                'expiring_7' => count(array_filter($exp, fn($c) => $c['not_after'] - time() < 7 * 86400)),
                'next' => $next ? ['cn' => $next['cn'], 'days' => (int)floor(($next['not_after'] - time()) / 86400), 'date' => date('Y-m-d', $next['not_after'])] : null,
                'expiring' => array_map(fn($c) => ['cn' => $c['cn'], 'serial' => $c['serial_hex'], 'days' => (int)floor(($c['not_after'] - time()) / 86400),
                    'date' => date('Y-m-d', $c['not_after'])], array_slice($exp, 0, 20)),
            ],
            'crl' => ['days' => $crl['days'] ?? null, 'next' => isset($crl['next']) ? date('c', $crl['next']) : null],
            'ca' => ['online' => ($agent['containers']['rzpki-ca'] ?? '') === 'running', 'intermediate_days' => $days('ica_pem'), 'root_days' => $days('root_pem'),
                'intermediates' => array_values(array_map(fn($c) => ['name' => $c['name'], 'code' => $c['slug'] === '' ? 'standaard' : $c['slug'],
                    'online' => ($agent['containers'][$c['container']] ?? '') === 'running',
                    'days' => $c['info'] ? (int)floor(($c['info']['not_after'] - time()) / 86400) : null], Cas::all(true)))],
            'pending' => count(Requests::list(null, 'pending')),
            'network' => $net,
            'deployments' => ['total' => $dep['total'], 'errors' => $dep['errors'], 'stale' => $dep['stale']],
            'backup' => ['last_ok' => $lastOk ?: null, 'age_days' => $lastOk ? (int)floor((time() - $lastOk) / 86400) : null, 'last_state' => $lastState],
            'update' => ['available' => !empty($ops['version']['available']), 'current' => (string)($ops['version']['current'] ?? ''),
                'latest' => Ops::label($ops['version'] ?? [])],
        ];
        // meldingen: [ernst, titel, uitleg, link, knoptekst]
        $al = [];
        $add = function (string $sev, string $title, string $text = '', string $href = '', string $btn = '') use (&$al) {
            $al[] = ['sev' => $sev, 'title' => $title, 'text' => $text, 'href' => $href, 'action' => $btn];
        };
        if (App::setting('root_installed') !== '1' || App::setting('ica_installed') !== '1') {
            $add('warn', 'De PKI is nog niet volledig geïnstalleerd', 'Installeer de root en de intermediate CA om certificaten uit te geven.', '/pki', 'Naar PKI-installatie');
        } elseif (!$s['ca']['online']) {
            $add('err', 'De intermediate CA draait niet', 'Er kunnen nu geen certificaten worden uitgegeven of vernieuwd (ook ACME niet).', '/pki', 'Naar PKI');
        }
        foreach (Cas::all() as $slug => $ca) {
            if ($slug === '') {
                continue;
            }
            if ($ca['state'] === 'error') {
                $add('warn', "Uitrollen van intermediate {$ca['name']} is mislukt", (string)$ca['error'], '/pki#intermediates', 'Naar PKI');
            } elseif ($ca['state'] === 'active' && ($agent['containers'][$ca['container']] ?? '') !== 'running') {
                $add('err', "Intermediate {$ca['name']} draait niet", 'Certificaten van dit intermediate kunnen nu niet worden uitgegeven, vernieuwd of ingetrokken.', '/pki#intermediates', 'Naar PKI');
            }
        }
        if ($s['crl']['days'] !== null && $s['crl']['days'] < 30) {
            $add($s['crl']['days'] < 7 ? 'err' : 'warn', 'De root-CRL ' . self::when((int)$s['crl']['days']),
                'Zet de root kort aan en vernieuw de CRL, anders kunnen programma\'s je certificaten weigeren.', '/pki', 'Root-CRL vernieuwen');
        }
        if ($s['certs']['expiring_7']) {
            $add('err', $s['certs']['expiring_7'] . ($s['certs']['expiring_7'] === 1 ? ' certificaat verloopt' : ' certificaten verlopen') . ' binnen 7 dagen',
                implode(', ', array_map(fn($c) => "{$c['cn']} ({$c['days']} d)", array_filter($s['certs']['expiring'], fn($c) => $c['days'] < 7))), '/certs', 'Bekijken');
        } elseif ($s['certs']['expiring_30']) {
            $add('warn', $s['certs']['expiring_30'] . ($s['certs']['expiring_30'] === 1 ? ' certificaat verloopt' : ' certificaten verlopen') . ' binnen 30 dagen',
                implode(', ', array_map(fn($c) => "{$c['cn']} ({$c['days']} d)", array_slice($s['certs']['expiring'], 0, 5))), '/certs', 'Bekijken');
        }
        if ($net['errors']) {
            $add('err', $net['errors'] . ($net['errors'] === 1 ? ' dienst' : ' diensten') . ' op het netwerk met een fout', 'Bijvoorbeeld niet vertrouwd, verlopen, of een naam die niet klopt.', '/network?f=problems', 'Bekijken');
        } elseif ($net['problems']) {
            $add('warn', $net['problems'] . ($net['problems'] === 1 ? ' dienst' : ' diensten') . ' op het netwerk met een waarschuwing', 'Bijvoorbeeld een onvolledige keten of een certificaat dat binnenkort verloopt.', '/network?f=problems', 'Bekijken');
        } elseif (!$net['last']) {
            $add('info', 'Het netwerk is nog niet gescand', 'Laat de portal zoeken welke certificaten er op je apparaten staan, en of ze kloppen.', '/network', 'Netwerkscan instellen');
        }
        if ($dep['errors']) {
            $add('err', $dep['errors'] . ($dep['errors'] === 1 ? ' automatische installatie mislukt' : ' automatische installaties mislukt'),
                implode(', ', array_slice($dep['error_names'], 0, 5)), '/deployments', 'Bekijken');
        }
        if ($dep['stale']) {
            $add('warn', $dep['stale'] . ($dep['stale'] === 1 ? ' installatie meldt' : ' installaties melden') . ' zich niet meer',
                'Al ' . Deployments::STALE_DAYS . ' dagen geen melding van rzpki deploy. Draait de timer nog (rzpki deploy timer)?', '/deployments', 'Bekijken');
        }
        if ($s['backup']['last_state'] === 'failed') {
            $add('err', 'De laatste backup is mislukt', 'Bekijk het log op de backuppagina.', '/backup', 'Naar backup');
        } elseif ($s['backup']['last_ok'] === null) {
            $add('warn', 'Er is nog geen backup gemaakt', App::setting('backup_auto') === '1' ? 'De automatische backup heeft nog niet gedraaid.' : 'Maak een herstelsleutel en zet automatische backups aan.', '/backup', 'Backup instellen');
        } elseif (($s['backup']['age_days'] ?? 0) > (App::setting('backup_freq') === 'weekly' ? 8 : 2)) {
            $add('warn', 'De laatste backup is ' . $s['backup']['age_days'] . ' dagen oud', App::setting('backup_auto') === '1' ? 'De automatische backup lijkt niet te draaien.' : 'Automatische backups staan uit.', '/backup', 'Naar backup');
        }
        if ($s['pending']) {
            $add('info', $s['pending'] . ($s['pending'] === 1 ? ' aanvraag wacht' : ' aanvragen wachten') . ' op goedkeuring', '', '/pending', 'Beoordelen');
        }
        if ($s['update']['available']) {
            $add('info', 'Update beschikbaar: ' . $s['update']['latest'], 'Je draait nu ' . $s['update']['current'] . '.', '/updates', 'Bekijken');
        }
        $rank = ['err' => 0, 'warn' => 1, 'info' => 2];
        usort($al, fn($x, $y) => $rank[$x['sev']] <=> $rank[$y['sev']]);
        $s['alerts'] = $al;
        $p = array_values(array_map(fn($x) => $x['title'] . '.', array_filter($al, fn($x) => $x['sev'] !== 'info')));
        $s['problems'] = $p;
        $s['ok'] = !$p;
        $s['time'] = date('c');
        return $s;
    }

    // ------------------------------------------------------------ Home Assistant (push via de REST-API van HA)
    /** Sensoren zoals ze in Home Assistant komen. */
    public static function haStates(array $st): array
    {
        $n = $st['certs']['next'];
        $attr = fn(string $name, string $icon, array $more = []) => ['friendly_name' => Brand::NAME . ' ' . $name, 'icon' => $icon] + $more;
        return [
            'binary_sensor.rzpki_ok' => [$st['ok'] ? 'off' : 'on', $attr('problemen', 'mdi:shield-alert', ['device_class' => 'problem', 'problemen' => $st['problems']])],
            'binary_sensor.rzpki_ca_online' => [$st['ca']['online'] ? 'on' : 'off', $attr('CA online', 'mdi:certificate', ['device_class' => 'running'])],
            'sensor.rzpki_certificaten_geldig' => [$st['certs']['valid'], $attr('geldige certificaten', 'mdi:certificate-outline', ['state_class' => 'measurement'])],
            'sensor.rzpki_bijna_verlopen' => [$st['certs']['expiring_30'], $attr('verlopen binnen 30 dagen', 'mdi:timer-alert-outline',
                ['state_class' => 'measurement', 'certificaten' => array_map(fn($c) => "{$c['cn']} ({$c['days']} d)", $st['certs']['expiring'])])],
            'sensor.rzpki_eerstvolgend_verloop' => [$n ? $n['days'] : 'unknown', $attr('eerstvolgend verloop', 'mdi:calendar-clock',
                ['unit_of_measurement' => 'd', 'certificaat' => $n['cn'] ?? null, 'datum' => $n['date'] ?? null])],
            'sensor.rzpki_root_crl_dagen' => [$st['crl']['days'] ?? 'unknown', $attr('root-CRL geldig nog', 'mdi:file-certificate-outline', ['unit_of_measurement' => 'd', 'verloopt' => $st['crl']['next']])],
            'sensor.rzpki_netwerk_problemen' => [$st['network']['problems'], $attr('netwerk: diensten met een probleem', 'mdi:lan-disconnect',
                ['state_class' => 'measurement', 'diensten' => $st['network']['total'], 'fouten' => $st['network']['errors'],
                 'laatste_scan' => $st['network']['last'] ? date('c', $st['network']['last']) : null])],
            'sensor.rzpki_wachten_op_goedkeuring' => [$st['pending'], $attr('wachten op goedkeuring', 'mdi:account-clock', ['state_class' => 'measurement'])],
            'sensor.rzpki_laatste_backup' => [$st['backup']['last_ok'] ? date('c', $st['backup']['last_ok']) : 'unknown',
                $attr('laatste backup', 'mdi:database-check', ['device_class' => 'timestamp', 'laatste_status' => $st['backup']['last_state']])],
            'binary_sensor.rzpki_update' => [$st['update']['available'] ? 'on' : 'off', $attr('update beschikbaar', 'mdi:update',
                ['device_class' => 'update', 'huidig' => $st['update']['current'], 'nieuwste' => $st['update']['latest']])],
        ];
    }

    public static function haConfig(): array
    {
        return ['url' => rtrim(App::setting('ha_url'), '/'), 'token' => App::unseal(App::setting('ha_token')),
            'verify' => App::setting('ha_verify') === '1', 'enabled' => App::setting('ha_enabled') === '1'];
    }

    /** Stuurt alle sensoren naar Home Assistant. Geeft per sensor de HTTP-code terug; gooit bij een verbindingsfout. */
    public static function haPush(?array $cfg = null, ?array $st = null): array
    {
        $c = $cfg ?? self::haConfig();
        if ($c['url'] === '' || $c['token'] === '') {
            throw new \RuntimeException('Vul het adres van Home Assistant en een token in.');
        }
        $st ??= self::status();
        $out = [];
        foreach (self::haStates($st) as $entity => [$state, $attrs]) {
            $code = self::haPost($c, '/api/states/' . $entity, ['state' => (string)$state, 'attributes' => $attrs], $err);
            if ($code === 0) {
                throw new \RuntimeException('Geen verbinding met Home Assistant: ' . $err);
            }
            if ($code === 401) {
                throw new \RuntimeException('Home Assistant weigert het token (401). Maak een nieuw langlevend toegangstoken aan in je HA-profiel.');
            }
            if ($code >= 400) {
                throw new \RuntimeException("Home Assistant gaf HTTP $code bij $entity.");
            }
            $out[$entity] = $code;
        }
        return $out;
    }

    private static function haPost(array $c, string $path, array $body, ?string &$err): int
    {
        $ch = curl_init($c['url'] . $path);
        $opts = [
            CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $c['token'], 'Content-Type: application/json'],
            CURLOPT_RETURNTRANSFER => true, CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_TIMEOUT => 10,
            CURLOPT_SSL_VERIFYPEER => $c['verify'], CURLOPT_SSL_VERIFYHOST => $c['verify'] ? 2 : 0,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS, CURLOPT_FOLLOWLOCATION => false,
        ];
        if ($c['verify'] && ($root = Pki::publicFile('root.crt.pem'))) {
            // systeem-CA's plus onze eigen root, net als bij de mail
            $f = App::$data . '/cache/ha-ca.pem';
            $bundle = (@file_get_contents('/etc/ssl/certs/ca-certificates.crt') ?: '') . "\n" . $root;
            if (@file_get_contents($f) !== $bundle) {
                file_put_contents($f, $bundle);
            }
            $opts[CURLOPT_CAINFO] = $f;
        }
        curl_setopt_array($ch, $opts);
        curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        return $code;
    }

    /** Elke 5 minuten: Home Assistant bijwerken (als ingesteld). Fouten één keer per uur in de auditlog. */
    public static function haCron(): void
    {
        $c = self::haConfig();
        if (!$c['enabled'] || $c['url'] === '' || $c['token'] === '') {
            return;
        }
        try {
            self::haPush($c);
            App::saveSettings(['ha_last_ok' => (string)time(), 'ha_last_error' => '']);
        } catch (\Throwable $e) {
            $prev = App::setting('ha_last_error');
            App::saveSettings(['ha_last_error' => $e->getMessage(), 'ha_last_error_at' => (string)time()]);
            if ($prev !== $e->getMessage()) {
                App::audit('ha_failed', $e->getMessage(), 'system');
            }
        }
    }

    public static function cron(): void
    {
        foreach (['expiryCron', 'networkCron', 'weeklyCron', 'haCron'] as $f) {
            try {
                self::$f();
            } catch (\Throwable $e) {
                error_log("monitor $f: " . $e->getMessage());
            }
        }
    }
}
