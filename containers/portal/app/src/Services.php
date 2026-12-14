<?php
declare(strict_types=1);

namespace RzPKI;

/** Overzicht van alle certificaten uit de step-ca database (incl. ACME). */
final class Certs
{
    /** Alle certificaten van alle intermediates (veld ca: '' = standaard, anders de korte naam). */
    public static function all(): array
    {
        $out = [];
        foreach (array_keys(Cas::all(true)) ?: [''] as $slug) {
            array_push($out, ...self::fromDb((string)$slug));
        }
        usort($out, fn($a, $b) => $b['not_before'] <=> $a['not_before']);
        return $out;
    }

    private static function fromDb(string $slug): array
    {
        $db = Cas::db($slug);
        try {
            $rows = App::$db->query("SELECT nkey, nvalue FROM `$db`.x509_certs")->fetchAll();
            $data = App::$db->query("SELECT nkey, nvalue FROM `$db`.x509_certs_data")->fetchAll(\PDO::FETCH_KEY_PAIR);
            $rev = App::$db->query("SELECT nkey, nvalue FROM `$db`.revoked_x509_certs")->fetchAll(\PDO::FETCH_KEY_PAIR);
        } catch (\PDOException $e) {
            return []; // intermediate nog niet geïnstalleerd
        }
        $out = [];
        foreach ($rows as $r) {
            $pem = Crypto::derToPem($r['nvalue']);
            $x = @openssl_x509_parse($pem);
            if (!$x) {
                continue;
            }
            $d = json_decode($data[$r['nkey']] ?? '{}', true) ?: [];
            $rv = isset($rev[$r['nkey']]) ? json_decode($rev[$r['nkey']], true) : null;
            $status = $rv ? 'revoked' : ($x['validTo_time_t'] < time() ? 'expired' : 'valid');
            $out[] = [
                'serial_dec' => $r['nkey'],
                'serial_hex' => Crypto::decToHex($r['nkey']),
                'cn' => $x['subject']['CN'] ?? ($x['name'] ?? ''),
                'san' => $x['extensions']['subjectAltName'] ?? '',
                'eku' => $x['extensions']['extendedKeyUsage'] ?? '',
                'not_before' => $x['validFrom_time_t'],
                'not_after' => $x['validTo_time_t'],
                'provisioner' => $d['provisioner']['name'] ?? '',
                'status' => $status,
                'revoked_at' => $rv ? strtotime($rv['RevokedAt'] ?? '') : null,
                'revoke_reason' => $rv['Reason'] ?? '',
                'pem' => $pem,
                'ca' => $slug,
            ];
        }
        return $out;
    }

    public static function find(string $hex): ?array
    {
        $hex = strtolower(ltrim($hex, '0'));
        foreach (self::all() as $c) {
            if ($c['serial_hex'] === $hex) {
                return $c;
            }
        }
        return null;
    }
}

/** Certificaataanvragen (portal + API) en goedkeuringsflow. */
final class Requests
{
    public const KINDS = [
        'web' => 'Webserver / TLS-server (SAN)',
        'client' => 'Client (mTLS, VPN)',
        'code' => 'Code signing (PowerShell / Authenticode)',
    ];

    /**
     * Nieuwe aanvraag volgens een template ($tpl: id of code; de oude typen web/client/code zijn de codes van
     * de starttemplates). Wordt automatisch goedgekeurd als het template of het API-token dat zegt.
     */
    public static function create(string|int $tpl, string $csrPem, ?string $keyFile, string $requester, string $source,
                                  string $note = '', bool $autoApprove = false, ?int $days = null): int
    {
        $t = Templates::find($tpl) ?? throw new HttpError(400, "Onbekend template: $tpl");
        $info = Crypto::csrInfo($csrPem);
        $flat = Crypto::flatSans($info['sans']);
        if ($info['cn'] === '' && !$flat) {
            throw new HttpError(400, 'De CSR heeft geen Common Name en geen SAN.');
        }
        if (App::setting('ica_installed') !== '1') {
            throw new HttpError(409, 'De intermediate CA is nog niet geïnstalleerd.');
        }
        $u = App::getUser($requester) ?? throw new HttpError(403, 'Onbekende gebruiker');
        $days = Templates::check($t, $info, $u, $days, $keyFile !== null);
        App::$db->prepare('INSERT INTO requests(kind, template_id, days, cn, sans, csr, key_file, requester, source, status, note, created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)')->execute([$t['slug'], $t['id'], $days, $info['cn'] ?: $flat[0], json_encode($info['sans']),
            $info['pem'], $keyFile, $requester, $source, 'pending', mb_substr($note, 0, 500), time()]);
        $id = (int)App::$db->lastInsertId();
        App::audit('request_created', "#$id {$t['slug']} {$info['cn']} via $source ($days dagen)", $requester);
        $pending = true;
        if ($autoApprove || $t['approval'] === 'auto') {
            try {
                self::approve($id, $requester . ' (auto)', true);
                $pending = false;
            } catch (HttpError $e) {
                // blijft pending met de foutmelding; een goedkeurder kan het opnieuw proberen
                error_log("auto-goedkeuren #$id: " . $e->getMessage());
            }
        }
        if ($pending) {
            Mailer::notify('notify_requests', Mailer::roleMails('approver'), "Aanvraag #$id wacht op goedkeuring: " . ($info['cn'] ?: $flat[0]),
                "Er is een nieuwe certificaataanvraag die goedgekeurd moet worden.\n\nAanvraag: #$id\nTemplate: {$t['name']}\n"
                . 'Naam: ' . ($info['cn'] ?: $flat[0]) . "\nSAN's: " . implode(', ', $flat) . "\nAanvrager: $requester\nGeldigheid: $days dagen\n"
                . ($note !== '' ? "Opmerking: $note\n" : '') . "\nBekijken: " . Mailer::link('/pending'));
        }
        return $id;
    }

    /** CN als SAN toevoegen als het template dat zegt en het een geldige naam, IP of e-mailadres is (en dat type mag). */
    public static function withCnSan(array $t, string $cn, array $sans): array
    {
        if ($t['san']['cn_as_san'] && $cn !== '' && !preg_match('/[\s,;]/', $cn)) {
            try {
                $cs = Crypto::parseSans($cn);
                foreach (['dns', 'ip', 'email'] as $k) {
                    if ($t['san'][$k]) {
                        $sans[$k] = array_values(array_unique([...$cs[$k], ...$sans[$k]]));
                    }
                }
            } catch (HttpError) {
            }
        }
        return $sans;
    }

    public static function get(int $id): ?array
    {
        $st = App::$db->prepare('SELECT * FROM requests WHERE id = ?');
        $st->execute([$id]);
        $r = $st->fetch();
        if ($r) {
            $r['sans'] = json_decode($r['sans'] ?: '{}', true) ?: ['dns' => [], 'ip' => [], 'email' => []];
        }
        return $r ?: null;
    }

    public static function list(?string $requester = null, ?string $status = null, int $limit = 300): array
    {
        $sql = 'SELECT * FROM requests WHERE 1=1';
        $args = [];
        if ($requester) {
            $sql .= ' AND requester = ?';
            $args[] = $requester;
        }
        if ($status) {
            $sql .= ' AND status = ?';
            $args[] = $status;
        }
        $st = App::$db->prepare($sql . ' ORDER BY id DESC LIMIT ' . (int)$limit);
        $st->execute($args);
        return array_map(function ($r) {
            $r['sans'] = json_decode($r['sans'] ?: '{}', true) ?: [];
            return $r;
        }, $st->fetchAll());
    }

    public static function approve(int $id, string $by, bool $auto = false): array
    {
        $r = self::get($id);
        if (!$r || $r['status'] !== 'pending') {
            throw new HttpError(409, 'Aanvraag bestaat niet of is niet meer pending.');
        }
        $byUser = explode(' ', $by)[0];
        if (!$auto && $r['requester'] === $byUser && App::setting('allow_self_approve') !== '1') {
            throw new HttpError(403, 'Vier-ogenprincipe: je kunt je eigen aanvraag niet goedkeuren.');
        }
        try {
            $t = !empty($r['template_id']) ? Templates::get((int)$r['template_id']) : null;
            if ($t) {
                Pki::ensureCaConfig();
                $info = Crypto::csrInfo($r['csr']);
                // het intermediate van het template tekent; namen buiten zijn beperkingen worden geweigerd
                $slug = Cas::forTemplate($t);
                if ($bad = Cas::problems($slug, $r['sans'], (string)$r['cn'])) {
                    throw new HttpError(400, implode(' ', $bad));
                }
                // nooit langer dan de intermediate (min. een dag marge)
                $icaLeft = (int)floor((Crypto::certInfo((string)Cas::get($slug)['cert_pem'])['not_after'] - time()) / 86400) - 1;
                $days = max(1, min((int)($r['days'] ?: $t['days']), $icaLeft));
                App::$db->prepare('UPDATE requests SET ca = ? WHERE id = ?')->execute([$slug, $id]);
                $res = Cas::client($slug)->signTemplate($r['csr'], $r['cn'], Crypto::flatSans($r['sans']), Templates::certClaims($t, $info), $days);
            } else {
                $res = App::stepCa()->sign($r['kind'], $r['csr'], $r['cn'], Crypto::flatSans($r['sans']));
            }
        } catch (\Throwable $e) {
            App::$db->prepare('UPDATE requests SET error = ? WHERE id = ?')->execute([$e->getMessage(), $id]);
            throw new HttpError(502, 'Tekenen mislukt: ' . $e->getMessage());
        }
        $info = Crypto::certInfo($res['crt']);
        $chain = implode('', array_map(fn($p) => trim($p) . "\n", array_slice($res['chain'], 1)));
        App::$db->prepare('UPDATE requests SET status = ?, serial_hex = ?, cert_pem = ?, chain_pem = ?, decided_by = ?,
            decided_at = ?, error = NULL WHERE id = ?')->execute(['issued', $info['serial_hex'], $res['crt'], $chain, $by, time(), $id]);
        App::audit('request_approved', "#$id {$r['cn']} serial {$info['serial_hex']}", $byUser);
        if (!$auto) {
            Mailer::notify('notify_decisions', Mailer::userMail($r['requester']), "Certificaat uitgegeven: {$r['cn']}",
                "Je aanvraag #$id voor {$r['cn']} is goedgekeurd door $byUser.\nGeldig tot: " . fmt_ts($info['not_after'], false)
                . "\n\nDownloaden: " . Mailer::link("/requests/$id"));
        }
        return self::get($id);
    }

    public static function reject(int $id, string $by, string $reason = ''): void
    {
        $r = self::get($id);
        if (!$r || $r['status'] !== 'pending') {
            throw new HttpError(409, 'Aanvraag is niet meer pending.');
        }
        App::$db->prepare('UPDATE requests SET status = ?, decided_by = ?, decided_at = ?, error = ? WHERE id = ?')
            ->execute(['rejected', $by, time(), $reason ?: null, $id]);
        self::deleteKey($r);
        App::audit('request_rejected', "#$id {$r['cn']} $reason", $by);
        Mailer::notify('notify_decisions', Mailer::userMail($r['requester']), "Aanvraag afgewezen: {$r['cn']}",
            "Je aanvraag #$id voor {$r['cn']} is afgewezen door $by." . ($reason !== '' ? "\nReden: $reason" : '')
            . "\n\nBekijken: " . Mailer::link("/requests/$id"));
    }

    /** Versleutelde privésleutel van de server wissen (na download, afwijzing of annulering). */
    public static function deleteKey(array $r): void
    {
        if (!empty($r['key_file'])) {
            $f = App::$data . '/keys/' . basename((string)$r['key_file']);
            if (is_file($f)) {
                file_put_contents($f, str_repeat("\0", (int)filesize($f)));
                unlink($f);
            }
            App::$db->prepare('UPDATE requests SET key_file = NULL WHERE id = ?')->execute([(int)$r['id']]);
        }
    }

    public static function fullchain(array $r): string
    {
        return trim((string)$r['cert_pem']) . "\n" . (string)$r['chain_pem'];
    }
}

/** Installatie en beheer van root en intermediate via de host-agent. */
final class Pki
{
    /** Herstelt PEM/DER-bestanden die met een tekstweergave van het certificaat zijn opgeslagen. */
    public static function repairPublicPems(): void
    {
        $s = App::settings();
        $fix = [];
        foreach (['root_pem', 'ica_pem'] as $k) {
            if ($s[$k] !== '' && !str_starts_with($s[$k], '-----BEGIN CERTIFICATE-----')) {
                $fix[$k] = Crypto::cleanPem($s[$k]);
            }
        }
        if (!$fix) {
            return;
        }
        App::saveSettings($fix);
        $root = $fix['root_pem'] ?? $s['root_pem'];
        $ica = $fix['ica_pem'] ?? $s['ica_pem'];
        if ($root !== '') {
            self::writePublic('root.crt.pem', $root);
            self::writePublic('root.crt', Crypto::pemToDer($root));
        }
        if ($ica !== '') {
            self::writePublic('intermediate.crt.pem', $ica);
            self::writePublic('intermediate.crt', Crypto::pemToDer($ica));
            self::writePublic('chain.pem', trim($ica) . "\n" . trim($root) . "\n");
        }
        App::audit('public_certs_repaired', implode(',', array_keys($fix)), 'system');
    }

    public static function writePublic(string $name, string $content): void
    {
        $f = App::$data . "/public/$name";
        file_put_contents($f . '.tmp', $content);
        rename($f . '.tmp', $f);
    }

    public static function publicFile(string $name): ?string
    {
        $f = App::$data . "/public/$name";
        return is_file($f) ? (string)file_get_contents($f) : null;
    }

    private static function rootParams(string $pass, string $vaultKey = ''): array
    {
        $s = App::settings();
        return [
            'passphrase' => $pass, 'vault_key' => $vaultKey, 'cn' => $s['root_cn'], 'o' => $s['org'], 'c' => strtoupper($s['country']),
            'days' => (int)$s['root_days'], 'key_type' => $s['root_key'], 'intermediate_days' => (int)$s['ica_days'],
            'crl_days' => (int)$s['root_crl_days'], 'publish_base_url' => App::publishBase(),
            'name_constraints' => $s['name_constraints'], 'crl_name' => self::crlName(),
        ];
    }

    /**
     * Een (extra) intermediate laten tekenen door de root, met eigen name constraints en geldigheid. De root gaat
     * daarvoor even aan (vault-sleutel) en daarna weer uit; de root-CRL wordt meteen vernieuwd.
     */
    public static function signIntermediate(string $csr, string $pass, string $vaultKey, string $nc, int $days): string
    {
        $agent = App::agent();
        $p = ['name_constraints' => $nc, 'intermediate_days' => $days] + self::rootParams($pass, $vaultKey);
        $ica = Crypto::cleanPem($agent->call('root/sign', $p + ['csr' => $csr], 300)['cert']);
        self::storeCrl($agent->call('root/crl', ['passphrase' => $pass, 'vault_key' => $vaultKey])['crl']);
        return $ica;
    }

    /** Bestandsnaam van de CRL van de huidige root: root.crl, of root-g2.crl enz. na het vervangen van de root. */
    public static function crlName(?int $gen = null): string
    {
        $gen ??= max(1, (int)App::setting('root_gen'));
        return $gen <= 1 ? 'root.crl' : "root-g$gen.crl";
    }

    private static function storeCrl(string $crlPem): void
    {
        $der = base64_decode(preg_replace('/-----[A-Z0-9 ]+-----|\s/', '', $crlPem));
        self::writePublic(self::crlName(), $der);
    }

    /**
     * Root aanmaken. De root blijft daarna aan (alleen in het geheugen) tot de beheerder de nieuwe
     * vault-sleutel heeft gedownload en gecontroleerd; pas dan wordt hij versleuteld en uitgezet.
     */
    public static function installRoot(string $pass): string
    {
        $res = App::agent()->call('root/install', self::rootParams($pass));
        $cert = $res['cert'];
        $cert = Crypto::cleanPem($cert);
        self::writePublic('root.crt.pem', $cert);
        self::writePublic('root.crt', Crypto::pemToDer($cert));
        App::saveSettings(['root_installed' => '1', 'root_pem' => $cert]);
        $crl = App::agent()->call('root/crl', ['passphrase' => $pass]);
        self::storeCrl($crl['crl']);
        App::audit('root_installed', Crypto::certInfo($cert)['sha256'] . ' vault ' . $res['fingerprint']);
        return (string)$res['fingerprint'];
    }

    public static function renewRootCrl(string $pass, string $vaultKey = ''): void
    {
        $crl = App::agent()->call('root/crl', ['passphrase' => $pass, 'vault_key' => $vaultKey]);
        self::storeCrl($crl['crl']);
        App::audit('root_crl_renewed');
    }

    /** @param callable(string):void $step voortgangsmelding */
    public static function installIntermediate(string $pass, string $vaultKey, callable $step): void
    {
        $s = App::settings();
        if ($s['root_installed'] !== '1') {
            throw new HttpError(409, 'Installeer eerst de root CA.');
        }
        if ($s['ica_installed'] === '1') {
            // anders worden de bestaande CA-sleutel en provisioner-sleutels overschreven
            throw new HttpError(409, 'De intermediate CA is al geïnstalleerd.');
        }
        $agent = App::agent();
        $step('Sleutel en CSR voor de intermediate maken');
        $csr = $agent->call('ca/prepare', ['cn' => $s['ica_cn'], 'key_type' => $s['ica_key']])['csr'];

        $step('Root CA tijdelijk openen en de intermediate laten tekenen');
        $ica = Crypto::cleanPem($agent->call('root/sign', self::rootParams($pass, $vaultKey) + ['csr' => $csr])['cert']);
        $crl = $agent->call('root/crl', ['passphrase' => $pass, 'vault_key' => $vaultKey])['crl'];
        self::storeCrl($crl);

        $step('Provisioners, templates en ca.json genereren');
        $ca = App::stepCa();
        $jwks = [];
        foreach ([...array_keys(StepCa::PROVISIONERS), 'tpl'] as $kind) {
            $jwks[$kind] = $ca->createProvisionerKey($kind);
        }
        $root = Crypto::cleanPem($s['root_pem']);
        self::writePublic('root.crt.pem', $root);
        self::writePublic('intermediate.crt.pem', $ica);
        self::writePublic('intermediate.crt', Crypto::pemToDer($ica));
        self::writePublic('chain.pem', trim($ica) . "\n" . trim($root) . "\n");

        $step('step-ca installeren en starten');
        $agent->call('ca/install', [
            'ca_json' => StepCa::caJson($s, $jwks),
            'templates' => StepCa::templates($s['org'], App::publishBase() . '/crl/ica.crl'),
            'root_pem' => $root, 'intermediate_pem' => $ica,
        ]);
        App::saveSettings(['ica_installed' => '1', 'ica_pem' => $ica, 'ca_config_v' => (string)StepCa::CONFIG_V]);
        App::audit('intermediate_installed', Crypto::certInfo($ica)['sha256']);

        $step('TLS-certificaat voor het portal uitgeven');
        self::issuePortalCert();
    }

    /**
     * Root vervangen als de passphrase kwijt is. De oude root wordt gearchiveerd (niet gewist), er komt een nieuwe root
     * met een nieuwe passphrase, en die tekent de bestaande intermediate-sleutel opnieuw. Uitgegeven certificaten blijven
     * daardoor geldig; apparaten moeten alleen de nieuwe root krijgen. Kan na een onderbreking opnieuw gestart worden:
     * de voortgang staat in de instelling root_replace.
     * Daarna blijft de nieuwe root aan tot de beheerder de nieuwe vault-sleutel heeft gedownload en gecontroleerd.
     *
     * @param callable(string):void $step voortgangsmelding
     * @return array{backup: ?string, archive: ?string, fingerprint: string}
     */
    public static function replaceRoot(string $pass, string $cn, bool $backup, string $vaultKey, callable $step): array
    {
        $s = App::settings();
        if ($s['root_installed'] !== '1' || $s['ica_installed'] !== '1') {
            throw new HttpError(409, 'Er is nog geen volledige PKI; installeer gewoon een root en intermediate.');
        }
        $agent = App::agent();
        $state = json_decode($s['root_replace'] ?: '{}', true) ?: [];
        $out = ['backup' => $state['backup'] ?? null, 'archive' => $state['archive'] ?? null, 'fingerprint' => ''];
        $save = function (array $st) use (&$state) {
            $state = $st + $state;
            App::saveSettings(['root_replace' => json_encode($state)]);
        };

        if (($state['stage'] ?? '') === '') {
            $step('Vangnet-backup maken en de oude root archiveren');
            $r = $agent->call('root/archive', ['backup' => $backup], 900);
            $out['backup'] = $r['backup'] ?? null;
            $out['archive'] = $r['archive'] ?? null;
            $gen = max(1, (int)$s['root_gen']) + 1;
            // vorige root en intermediate bewaren voor de overgang; de oude root-CRL blijft op zijn adres staan
            App::saveSettings(['root_prev_pem' => $s['root_pem'], 'ica_prev_pem' => $s['ica_pem'], 'root_gen' => (string)$gen]);
            self::writePublic('root-vorige.crt.pem', $s['root_pem']);
            self::writePublic('root-vorige.crt', Crypto::pemToDer($s['root_pem']));
            $save(['stage' => 'archived', 'backup' => $out['backup'], 'archive' => $out['archive'], 'gen' => $gen, 'at' => time()]);
            App::audit('root_archived', ($out['archive'] ?? '') . ($out['backup'] ? " vangnet {$out['backup']}" : ''));
        }

        if ($state['stage'] === 'archived') {
            $step('Nieuwe root CA maken');
            App::saveSettings(['root_cn' => $cn]);
            $res = $agent->call('root/install', self::rootParams($pass));
            $cert = Crypto::cleanPem($res['cert']);
            self::writePublic('root.crt.pem', $cert);
            self::writePublic('root.crt', Crypto::pemToDer($cert));
            App::saveSettings(['root_pem' => $cert]);
            $save(['stage' => 'root', 'fingerprint' => $res['fingerprint']]);
            App::audit('root_installed', Crypto::certInfo($cert)['sha256'] . ' vault ' . $res['fingerprint'] . ' (vervangende root)');
        }

        if ($state['stage'] === 'root') {
            $s = App::settings();
            $step('Intermediate opnieuw laten tekenen door de nieuwe root (zelfde sleutel)');
            $csr = $agent->call('ca/recert-csr', [])['csr'];
            $ica = Crypto::cleanPem($agent->call('root/sign', self::rootParams($pass, $vaultKey) + ['csr' => $csr])['cert']);
            self::storeCrl($agent->call('root/crl', ['passphrase' => $pass, 'vault_key' => $vaultKey])['crl']);

            $step('step-ca overzetten op de nieuwe root');
            $agent->call('ca/recertify', ['root_pem' => $s['root_pem'], 'intermediate_pem' => $ica]);
            $root = $s['root_pem'];
            self::writePublic('intermediate.crt.pem', $ica);
            self::writePublic('intermediate.crt', Crypto::pemToDer($ica));
            self::writePublic('chain.pem', trim($ica) . "\n" . trim($root) . "\n");
            App::saveSettings(['ica_pem' => $ica, 'root_replaced_at' => (string)time()]);
            // downloads van bestaande certificaten krijgen de nieuwe keten
            $oldFp = Crypto::certInfo($s['ica_prev_pem'])['sha256'] ?? '';
            $upd = App::$db->prepare('UPDATE requests SET chain_pem = ? WHERE id = ?');
            foreach (App::$db->query("SELECT id, chain_pem FROM requests WHERE chain_pem IS NOT NULL AND chain_pem <> ''") as $r) {
                try {
                    $fp = Crypto::certInfo(Crypto::cleanPem((string)$r['chain_pem']))['sha256'];
                } catch (\Throwable) {
                    continue;
                }
                if ($oldFp !== '' && $fp === $oldFp) {
                    $upd->execute([trim($ica) . "\n", $r['id']]);
                }
            }
            App::audit('intermediate_recertified', Crypto::certInfo($ica)['sha256']);
            $save(['stage' => 'extra']);
        }

        if ($state['stage'] === 'extra') {
            Cas::recertifyExtras($pass, $vaultKey, $step);
            $save(['stage' => 'ca']);
        }

        if ($state['stage'] === 'ca') {
            $step('Nieuw TLS-certificaat voor het portal');
            try {
                self::issuePortalCert();
            } catch (\Throwable $e) {
                App::audit('portal_cert_renew_failed', $e->getMessage(), 'system');
            }
            $out['fingerprint'] = (string)($state['fingerprint'] ?? '');
            App::saveSettings(['root_replace' => '']);
            Mailer::notify('notify_system', Mailer::roleMails('admin'), 'Root CA vervangen',
                "De root CA van Rz//PKI is vervangen door " . App::setting('root_cn') . ".\n\n"
                . "Uitgegeven certificaten blijven geldig. Zet de nieuwe root op al je apparaten:\n"
                . Mailer::link('/acme') . "\n");
        }
        return $out;
    }

    /** Einde van de overgang: de vorige root en intermediate gaan uit de keten van het portal. */
    public static function finishRootTransition(): void
    {
        App::saveSettings(['root_prev_pem' => '', 'ica_prev_pem' => '']);
        try {
            self::issuePortalCert();
        } catch (\Throwable) {
        }
        App::audit('root_transition_done');
    }

    /**
     * Brengt de configuratie van een bestaande CA op de huidige versie (bijv. de templates-provisioner toevoegen).
     * Herstart step-ca; bij een fout zet de agent de oude configuratie terug.
     */
    public static function ensureCaConfig(): void
    {
        $s = App::settings();
        if ($s['ica_installed'] !== '1' || (int)$s['ca_config_v'] >= StepCa::CONFIG_V) {
            return;
        }
        $ca = App::stepCa();
        $jwks = [];
        foreach (array_keys(StepCa::PROVISIONERS) as $kind) {
            $jwks[$kind] = $ca->publicJwkFor($kind) ?? throw new \RuntimeException("Provisioner-sleutel '$kind' ontbreekt");
        }
        $jwks['tpl'] = $ca->publicJwkFor('tpl') ?? $ca->createProvisionerKey('tpl');
        if ($ssh = $ca->publicJwkFor('ssh')) {
            $jwks['ssh'] = $ssh;
        }
        App::agent()->call('ca/configure', [
            'ca_json' => StepCa::caJson($s, $jwks),
            'templates' => StepCa::templates($s['org'], App::publishBase() . '/crl/ica.crl'),
        ]);
        App::saveSettings(['ca_config_v' => (string)StepCa::CONFIG_V]);
        App::audit('ca_reconfigured', 'versie ' . StepCa::CONFIG_V . ' (certificaattemplates)', 'system');
    }

    /**
     * SAN's van het portal-certificaat: de FQDN plus de extra namen uit de instellingen.
     * @return array{dns: string[], ip: string[], email: string[]}
     */
    public static function portalSans(?string $extra = null, ?string $fqdn = null): array
    {
        $fqdn ??= App::setting('fqdn');
        $x = Crypto::parseSans($extra ?? App::setting('portal_sans'));
        if ($x['email']) {
            throw new HttpError(400, 'Een e-mailadres hoort niet in het portal-certificaat: ' . implode(', ', $x['email']));
        }
        foreach ($x['dns'] as $d) {
            if (str_starts_with($d, '*')) {
                throw new HttpError(400, "Geen wildcard in het portal-certificaat: $d");
            }
        }
        $sans = ['dns' => array_values(array_unique(array_merge([$fqdn], $x['dns']))), 'ip' => $x['ip'], 'email' => []];
        if (count($sans['dns']) + count($sans['ip']) > 11) {
            throw new HttpError(400, 'Maximaal 10 extra namen voor het portal-certificaat.');
        }
        return $sans;
    }

    public static function issuePortalCert(): void
    {
        $fqdn = App::setting('fqdn');
        $key = Crypto::genKey('ec256');
        $sans = self::portalSans();
        $csr = Crypto::buildCsr($key, $fqdn, App::setting('org'), $sans);
        $res = App::stepCa()->sign('web', $csr, $fqdn, Crypto::flatSans($sans));
        openssl_pkey_export($key, $keyPem);
        $tls = App::$data . '/tls';
        file_put_contents("$tls/portal.key.new", $keyPem);
        chmod("$tls/portal.key.new", 0600);
        // Tijdens de overgang naar een nieuwe root ook het vorige intermediate-certificaat (zelfde sleutel) meesturen,
        // zodat browsers die alleen de oude root kennen het portal nog vertrouwen.
        $prev = App::setting('ica_prev_pem');
        file_put_contents("$tls/portal.crt.new", trim($res['crt']) . "\n" . trim((string)self::publicFile('intermediate.crt.pem')) . "\n"
            . ($prev !== '' ? trim($prev) . "\n" : ''));
        rename("$tls/portal.key.new", "$tls/portal.key");
        rename("$tls/portal.crt.new", "$tls/portal.crt");
        App::saveSettings(['portal_cert_expires' => (string)Crypto::certInfo($res['crt'])['not_after']]);
        try {
            App::agent()->call('portal/reload', []);
        } catch (\Throwable) {
            // herlaadt bij volgende herstart
        }
        App::audit('portal_cert_issued', implode(', ', Crypto::flatSans($sans)), App::user()['username'] ?? 'system');
    }

    /** Vernieuw het portal-certificaat automatisch als het binnen 30 dagen verloopt (max. 1 poging per uur). */
    public static function renewPortalCertIfDue(): void
    {
        $s = App::settings();
        $exp = (int)($s['portal_cert_expires'] ?? 0);
        if ($s['ica_installed'] !== '1' || $exp === 0 || $exp - time() > 30 * 86400
            || (int)($s['portal_cert_try'] ?? 0) > time() - 3600) {
            return;
        }
        App::saveSettings(['portal_cert_try' => (string)time()]);
        try {
            self::issuePortalCert();
        } catch (\Throwable $e) {
            error_log('Portal-certificaat vernieuwen mislukt: ' . $e->getMessage());
            App::audit('portal_cert_renew_failed', $e->getMessage(), 'system');
        }
    }

    /** Intermediate-CRL van step-ca, 1 uur gecached. */
    public static function icaCrl(string $slug = ''): ?string
    {
        if ($slug !== '' && !isset(Cas::all(true)[$slug])) {
            return null;
        }
        $cache = App::$data . '/cache/' . ($slug === '' ? 'ica' : "ica-$slug") . '.crl';
        if (is_file($cache) && filemtime($cache) > time() - 3600) {
            return (string)file_get_contents($cache);
        }
        $ch = curl_init(Cas::url($slug) . '/1.0/crl');
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10,
            CURLOPT_CAINFO => App::$data . '/public/root.crt.pem']);
        $res = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        if ($res !== false && $code === 200) {
            file_put_contents($cache, $res);
            return $res;
        }
        return is_file($cache) ? (string)file_get_contents($cache) : null;
    }

    public static function rootCrlInfo(?int $gen = null): ?array
    {
        $der = self::publicFile(self::crlName($gen));
        if (!$der) {
            return null;
        }
        $p = proc_open(['openssl', 'crl', '-inform', 'DER', '-noout', '-nextupdate', '-lastupdate'],
            [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
        fwrite($pipes[0], $der);
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($p);
        preg_match('/nextUpdate=(.+)/', (string)$out, $n);
        preg_match('/lastUpdate=(.+)/', (string)$out, $l);
        $next = isset($n[1]) ? strtotime(trim($n[1])) : null;
        return ['next' => $next, 'last' => isset($l[1]) ? strtotime(trim($l[1])) : null, 'days' => days_left($next)];
    }
}

/** GPG-sleutels en RPM-signing (OpenPGP, geen X.509). */
final class Gpg
{
    private static function home(): string
    {
        $h = App::$data . '/gnupg';
        if (!is_dir($h)) {
            mkdir($h, 0700, true);
        }
        return $h;
    }

    private static function run(array $cmd, string $stdin = ''): string
    {
        $p = proc_open($cmd, [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes, null, ['GNUPGHOME' => self::home(), 'HOME' => self::home()]);
        fwrite($pipes[0], $stdin);
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]);
        $err = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        if (proc_close($p) !== 0) {
            throw new HttpError(500, 'GPG-fout: ' . trim(substr((string)$err, -400)));
        }
        return (string)$out;
    }

    public static function keys(): array
    {
        $out = self::run(['gpg', '--batch', '--with-colons', '--fingerprint', '--list-secret-keys']);
        $keys = [];
        $cur = null;
        foreach (explode("\n", $out) as $line) {
            $f = explode(':', $line);
            if ($f[0] === 'sec') {
                $keys[] = ['bits' => $f[2], 'created' => (int)$f[5], 'expires' => (int)$f[6], 'uids' => [], 'fpr' => ''];
                $cur = count($keys) - 1;
            } elseif ($f[0] === 'fpr' && $cur !== null && $keys[$cur]['fpr'] === '') {
                $keys[$cur]['fpr'] = $f[9];
            } elseif ($f[0] === 'uid' && $cur !== null) {
                $keys[$cur]['uids'][] = $f[9];
            }
        }
        return $keys;
    }

    public static function generate(string $name, string $email, int $years): void
    {
        if (!preg_match('/^[A-Za-z0-9 ._()-]{2,64}$/', $name) || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            throw new HttpError(400, 'Ongeldige naam of e-mail');
        }
        $years = max(1, min($years, 10));
        self::run(['gpg', '--batch', '--gen-key'], "Key-Type: RSA\nKey-Length: 4096\nKey-Usage: sign\nName-Real: $name\n"
            . "Name-Email: $email\nExpire-Date: {$years}y\n%no-protection\n%commit\n");
    }

    public static function publicKey(string $fpr): string
    {
        if (!preg_match('/^[A-F0-9]{40}$/', $fpr)) {
            throw new HttpError(400, 'Ongeldige fingerprint');
        }
        return self::run(['gpg', '--batch', '--armor', '--export', $fpr]);
    }

    public static function signRpm(string $tmpFile, string $fpr): void
    {
        if (!preg_match('/^[A-F0-9]{40}$/', $fpr)) {
            throw new HttpError(400, 'Ongeldige fingerprint');
        }
        self::run(['rpmsign', '--define', "_gpg_name $fpr", '--define', '_gpg_path ' . self::home(),
            '--define', '_gpg_sign_cmd_extra_args --batch --pinentry-mode loopback', '--addsign', $tmpFile]);
    }
}
