<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Intermediates. De standaard-intermediate (slug '') staat in de instellingen (ica_pem, ica_cn); extra intermediates
 * staan in de tabel cas en draaien elk als eigen step-ca (container rzpki-ca-<slug>, database stepca_<slug>,
 * eigen hostpoort voor ACME). Elk intermediate kan name constraints hebben: alleen de opgegeven domeinen en
 * netwerken. Een template kiest welk intermediate tekent.
 */
final class Cas
{
    public const SLUG_RE = '/^[a-z][a-z0-9]{1,15}$/';
    public const STATE = ['active' => ['Actief', 'p-ok'], 'preparing' => ['Wordt uitgerold', 'p-warn'], 'error' => ['Mislukt', 'p-err']];

    public static function migrate(string $ai, string $text): void
    {
        App::$db->exec("CREATE TABLE IF NOT EXISTS cas (id $ai, slug VARCHAR(16) NOT NULL UNIQUE, name VARCHAR(64) NOT NULL,
            key_type VARCHAR(8), days INT, dns $text, ips $text, excl $text, cert_pem $text, port INT, state VARCHAR(16),
            error $text, created_by VARCHAR(32), created_at INT)");
        try {
            App::$db->exec('ALTER TABLE cas ADD COLUMN acme_host VARCHAR(253)');
        } catch (\PDOException) {
            // bestaat al
        }
    }

    // ------------------------------------------------------------ lezen
    /** Extra intermediates uit de tabel (per verzoek gecachet; elke wijziging wist de cache). */
    private static ?array $cache = null;

    /** Alle intermediates: eerst de standaard, dan de extra (op naam). */
    public static function all(bool $activeOnly = false): array
    {
        $out = [];
        $s = App::settings();
        if ($s['ica_installed'] === '1' && $s['ica_pem'] !== '') {
            $out[''] = self::shape(['slug' => '', 'name' => $s['ica_cn'], 'cert_pem' => $s['ica_pem'], 'state' => 'active',
                'port' => (int)(getenv('CA_PUBLIC_PORT') ?: 9000), 'key_type' => $s['ica_key'], 'days' => (int)$s['ica_days'], 'error' => '']);
        }
        if (self::$cache === null) {
            self::$cache = [];
            try {
                foreach (App::$db->query('SELECT * FROM cas ORDER BY name') as $r) {
                    self::$cache[$r['slug']] = self::shape($r);
                }
            } catch (\PDOException) {
            }
        }
        $out += self::$cache;
        return $activeOnly ? array_filter($out, fn($c) => $c['state'] === 'active') : $out;
    }

    public static function get(string $slug): ?array
    {
        return self::all()[$slug] ?? null;
    }

    private static function shape(array $r): array
    {
        $r['slug'] = (string)$r['slug'];
        $r['info'] = $r['cert_pem'] ? Crypto::certInfo((string)$r['cert_pem']) : null;
        $r['nc'] = $r['cert_pem'] ? self::constraintsOf((string)$r['cert_pem']) : ['dns' => [], 'ip' => [], 'excl_dns' => [], 'excl_ip' => []];
        $r['label'] = $r['slug'] === '' ? $r['name'] . ' (standaard)' : $r['name'];
        $r['container'] = $r['slug'] === '' ? 'rzpki-ca' : 'rzpki-ca-' . $r['slug'];
        $r['host'] = (string)($r['acme_host'] ?? '') ?: App::setting('fqdn');
        $r['acme'] = 'https://' . $r['host'] . ':' . (int)$r['port'] . '/acme/acme/directory';
        $r['file'] = $r['slug'] === '' ? 'intermediate' : 'intermediate-' . $r['slug'];
        return $r;
    }

    /** Naam voor weergave (standaard: alleen de naam). */
    public static function label(string $slug): string
    {
        $c = self::get($slug);
        return $c ? $c['name'] : ($slug === '' ? 'standaard' : $slug);
    }

    /** Het intermediate (PEM) dat dit certificaat getekend heeft; anders de standaard. */
    public static function issuerOf(string $certPem): string
    {
        $x = @openssl_x509_parse($certPem);
        $aki = strtoupper(trim(str_replace('keyid:', '', (string)($x['extensions']['authorityKeyIdentifier'] ?? ''))));
        $main = '';
        foreach (self::all() as $slug => $c) {
            $pem = (string)$c['cert_pem'];
            if ($slug === '') {
                $main = $pem;
            }
            $y = @openssl_x509_parse($pem);
            $ski = strtoupper(trim((string)($y['extensions']['subjectKeyIdentifier'] ?? '')));
            if ($aki !== '' && $ski !== '' && $aki === $ski) {
                return $pem;
            }
        }
        return $main !== '' ? $main : (string)Pki::publicFile('intermediate.crt.pem');
    }

    public static function db(string $slug): string
    {
        $main = preg_replace('/[^a-z0-9_]/i', '', getenv('STEPCA_DB') ?: 'stepca');
        return $slug === '' ? $main : $main . '_' . $slug;
    }

    public static function url(string $slug): string
    {
        if ($slug === '') {
            return getenv('CA_URL') ?: 'https://rzpki-ca:9000';
        }
        $c = self::get($slug) ?? throw new HttpError(404, "Onbekend intermediate: $slug");
        // productie: elke CA is in het containernetwerk bereikbaar als rzpki-ca-<slug>:9000; ontwikkeling: localhost:<poort>
        $tpl = getenv('CA_URL_TEMPLATE') ?: 'https://rzpki-ca-{slug}:9000';
        return str_replace(['{slug}', '{port}'], [$slug, (string)(int)$c['port']], $tpl);
    }

    public static function provDir(string $slug): string
    {
        return App::$data . ($slug === '' ? '/provisioners' : '/provisioners-' . $slug);
    }

    public static function client(string $slug): StepCa
    {
        if ($slug !== '' && (self::get($slug)['state'] ?? '') !== 'active') {
            throw new HttpError(409, "Intermediate $slug is niet actief.");
        }
        return new StepCa(self::url($slug), App::$data . '/public/root.crt.pem', self::provDir($slug));
    }

    /** Het intermediate van een template ('' als dat niet (meer) bestaat of niet actief is). */
    public static function forTemplate(?array $t): string
    {
        $slug = (string)($t['ca'] ?? '');
        return $slug !== '' && isset(self::all(true)[$slug]) ? $slug : '';
    }

    // ------------------------------------------------------------ name constraints
    /** Name constraints uit een certificaat (zoals openssl ze toont). */
    public static function constraintsOf(string $pem): array
    {
        $out = ['dns' => [], 'ip' => [], 'excl_dns' => [], 'excl_ip' => []];
        $x = @openssl_x509_parse($pem);
        $txt = (string)($x['extensions']['nameConstraints'] ?? '');
        $mode = '';
        foreach (preg_split('/\r?\n/', $txt) as $l) {
            $l = trim($l);
            if (stripos($l, 'Permitted') === 0) {
                $mode = '';
            } elseif (stripos($l, 'Excluded') === 0) {
                $mode = 'excl_';
            } elseif (preg_match('/^DNS:(.+)$/', $l, $m)) {
                $out[$mode . 'dns'][] = strtolower(ltrim(trim($m[1]), '.'));
            } elseif (preg_match('#^IP:([0-9a-fA-F:.]+)/([0-9a-fA-F:.]+)$#', $l, $m)) {
                $out[$mode . 'ip'][] = self::maskToCidr($m[1], $m[2]);
            }
        }
        return $out;
    }

    private static function maskToCidr(string $ip, string $mask): string
    {
        $bin = @inet_pton($mask);
        if ($bin === false) {
            return "$ip/$mask";
        }
        $bits = 0;
        foreach (str_split($bin) as $c) {
            $bits += substr_count(decbin(ord($c)), '1');
        }
        return "$ip/$bits";
    }

    /** Domeinen uit vrije tekst (komma, spatie of regel); *. en voorloop-punt worden weggehaald. */
    public static function parseDomains(string $s): array
    {
        $out = [];
        foreach (preg_split('/[\s,;]+/', strtolower($s), -1, PREG_SPLIT_NO_EMPTY) as $d) {
            $d = ltrim(preg_replace('/^\*\./', '', $d), '.');
            if (!preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $d)) {
                throw new HttpError(400, "Ongeldig domein: $d");
            }
            $out[$d] = $d;
        }
        return array_values($out);
    }

    /** Netwerken (CIDR) uit vrije tekst; een los adres wordt /32 (of /128). */
    public static function parseNets(string $s): array
    {
        $out = [];
        foreach (preg_split('/[\s,;]+/', $s, -1, PREG_SPLIT_NO_EMPTY) as $n) {
            [$ip, $len] = array_pad(explode('/', $n, 2), 2, null);
            $bin = @inet_pton((string)$ip);
            $max = $bin === false ? 0 : strlen($bin) * 8;
            if ($bin === false || ($len !== null && (!ctype_digit($len) || (int)$len > $max))) {
                throw new HttpError(400, "Ongeldig netwerk: $n (gebruik bijv. 192.168.2.0/24)");
            }
            $len = $len === null ? $max : (int)$len;
            $net = inet_ntop(self::applyMask($bin, $len));
            $out["$net/$len"] = "$net/$len";
        }
        return array_values($out);
    }

    private static function applyMask(string $bin, int $len): string
    {
        $out = '';
        foreach (str_split($bin) as $i => $c) {
            $keep = max(0, min(8, $len - $i * 8));
            $out .= chr(ord($c) & (0xFF << (8 - $keep)) & 0xFF);
        }
        return $out;
    }

    /** OpenSSL-notatie voor de root: permitted;DNS:thuis.lan,permitted;IP:192.168.0.0/255.255.0.0,excluded;DNS:… */
    public static function constraintString(array $dns, array $nets, array $exclDns, array $exclNets = []): string
    {
        // alleen domeinen: dan ook geen IP-adressen (zonder IP-regel zou elk IP-adres mogen)
        if ($dns && !$nets && !$exclNets) {
            $exclNets = ['0.0.0.0/0', '::/0'];
        }
        $p = [];
        foreach ($dns as $d) {
            $p[] = "permitted;DNS:$d";
        }
        foreach ($nets as $n) {
            [$ip, $len] = explode('/', $n);
            $bytes = strlen((string)inet_pton($ip));
            $mask = inet_ntop(self::applyMask(str_repeat("\xFF", $bytes), (int)$len));
            $p[] = "permitted;IP:$ip/$mask";
        }
        foreach ($exclDns as $d) {
            $p[] = "excluded;DNS:$d";
        }
        foreach ($exclNets as $n) {
            [$ip, $len] = explode('/', $n);
            $bytes = strlen((string)inet_pton($ip));
            $p[] = "excluded;IP:$ip/" . inet_ntop(self::applyMask(str_repeat("\xFF", $bytes), (int)$len));
        }
        return implode(',', $p);
    }

    /**
     * Namen die het intermediate niet mag tekenen (dan weigeren browsers en andere software het certificaat).
     * @param array{dns: string[], ip: string[], email: string[]} $sans
     * @return string[] meldingen
     */
    public static function problems(string $slug, array $sans, string $cn = ''): array
    {
        $c = self::get($slug);
        if (!$c || !$c['cert_pem']) {
            return [];
        }
        $sans += ['dns' => [], 'ip' => [], 'email' => []];
        // OpenSSL toetst de CN als DNS-naam als er geen DNS-SAN is en de CN op een hostnaam lijkt
        if (!$sans['dns'] && preg_match('/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i', $cn) && !filter_var($cn, FILTER_VALIDATE_IP)) {
            $sans['dns'][] = strtolower($cn);
        }
        $bad = Crypto::nameConstraintViolations((string)$c['cert_pem'], $sans);
        return $bad ? ['Buiten de beperkingen van intermediate "' . $c['name'] . '" (' . self::ncText($c) . '): '
            . implode(', ', $bad) . '. Browsers weigeren zo\'n certificaat.'] : [];
    }

    /** Korte omschrijving van de beperkingen. */
    public static function ncText(array $c): string
    {
        $nc = $c['nc'];
        // interne namen van step-ca zelf (eigen TLS-certificaat) niet tonen
        $nc['dns'] = array_values(array_filter($nc['dns'], fn($d) => $d !== 'localhost' && !preg_match('/^rzpki-ca-[a-z0-9]+$/', $d)));
        if (!$nc['dns'] && !$nc['ip'] && !$nc['excl_dns'] && !$nc['excl_ip']) {
            return 'geen beperking';
        }
        $p = [];
        if ($nc['dns']) {
            $p[] = implode(', ', $nc['dns']);
        }
        if ($nc['ip']) {
            $p[] = implode(', ', $nc['ip']);
        }
        $noIp = (bool)array_filter($nc['excl_ip'], fn($n) => str_ends_with($n, '/0'));
        $excl = [...$nc['excl_dns'], ...array_filter($nc['excl_ip'], fn($n) => !str_ends_with($n, '/0'))];
        if ($excl) {
            $p[] = 'niet: ' . implode(', ', $excl);
        }
        if ($noIp && !$nc['ip']) {
            $p[] = 'geen IP-adressen';
        }
        return implode(' · ', $p);
    }

    // ------------------------------------------------------------ uitrollen
    /**
     * Nieuw intermediate naast de bestaande: sleutel in een nieuwe step-ca-container, de root tekent (met de
     * name constraints), daarna starten. Kan na een fout opnieuw: een bestaande rij met state error wordt hergebruikt.
     * @param callable(string):void $step
     */
    public static function deploy(array $in, string $pass, string $vaultKey, string $by, callable $step): array
    {
        $s = App::settings();
        if ($s['root_installed'] !== '1' || $s['ica_installed'] !== '1') {
            throw new HttpError(409, 'Installeer eerst de root en de standaard-intermediate.');
        }
        $slug = strtolower(trim((string)($in['slug'] ?? '')));
        $name = trim((string)($in['name'] ?? ''));
        $key = (string)($in['key_type'] ?? 'ec256');
        $days = (int)($in['days'] ?? 0);
        if (!preg_match(self::SLUG_RE, $slug) || $slug === 'main') {
            throw new HttpError(400, 'Korte naam: 2-16 kleine letters en cijfers, beginnend met een letter (bijv. lab).');
        }
        if (!preg_match('/^[A-Za-z0-9 .()_-]{2,64}$/', $name)) {
            throw new HttpError(400, 'Naam: letters, cijfers, spatie en . ( ) _ - (bijv. Lab Issuing CA).');
        }
        if (!in_array($key, ['ec256', 'ec384', 'rsa3072', 'rsa4096'], true)) {
            throw new HttpError(400, 'Onbekend sleuteltype.');
        }
        $rootLeft = (int)floor((Crypto::certInfo($s['root_pem'])['not_after'] - time()) / 86400) - 1;
        if ($days < 30 || $days > $rootLeft) {
            throw new HttpError(400, "Geldigheid: 30 tot $rootLeft dagen (niet langer dan de root).");
        }
        $dns = self::parseDomains((string)($in['dns'] ?? ''));
        $nets = self::parseNets((string)($in['ips'] ?? ''));
        $excl = self::parseDomains((string)($in['excl'] ?? ''));
        if (!$dns && !$nets && empty($in['no_constraints'])) {
            throw new HttpError(400, 'Vul minstens één domein of netwerk in (of kies bewust voor geen beperking).');
        }
        // step-ca maakt zijn eigen TLS-certificaat met dit intermediate: die namen moeten binnen de beperkingen vallen
        $host = strtolower(trim((string)($in['acme_host'] ?? '')));
        if ($host === '') {
            $host = $dns ? "ca-$slug." . $dns[0] : App::setting('fqdn');
        }
        if (!preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $host)) {
            throw new HttpError(400, "Ongeldige ACME-hostnaam: $host");
        }
        $in2 = fn(string $n, array $list) => (bool)array_filter($list, fn($d) => $n === $d || str_ends_with($n, ".$d"));
        if (($dns && !$in2($host, $dns)) || $in2($host, $excl)) {
            throw new HttpError(400, "De ACME-hostnaam $host moet binnen de toegestane domeinen vallen (bijv. ca-$slug." . ($dns[0] ?? 'thuis.lan')
                . '); step-ca gebruikt hem voor zijn eigen TLS-certificaat. Zet hem in de DNS op het adres van deze server.');
        }
        $nc = self::constraintString($dns ? [...$dns, "rzpki-ca-$slug", 'localhost'] : [], $nets, $excl);
        if (strlen($nc) > 2000) {
            throw new HttpError(400, 'Te veel domeinen en netwerken.');
        }
        foreach (self::all() as $c) {
            if (strcasecmp($c['name'], $name) === 0 && $c['slug'] !== $slug) {
                throw new HttpError(400, "Er is al een intermediate met de naam $name.");
            }
        }
        $old = App::$db->prepare('SELECT * FROM cas WHERE slug = ?');
        $old->execute([$slug]);
        $row = $old->fetch();
        if ($row && $row['state'] === 'active') {
            throw new HttpError(409, "Er is al een actief intermediate met de korte naam $slug.");
        }
        $vals = [$name, $key, $days, json_encode($dns), json_encode($nets), json_encode($excl), $host, 'preparing', $by, time()];
        if ($row) {
            App::$db->prepare('UPDATE cas SET name = ?, key_type = ?, days = ?, dns = ?, ips = ?, excl = ?, acme_host = ?, state = ?, error = NULL,
                created_by = ?, created_at = ? WHERE slug = ?')->execute([...$vals, $slug]);
        } else {
            App::$db->prepare('INSERT INTO cas (name, key_type, days, dns, ips, excl, acme_host, state, created_by, created_at, slug)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)')->execute([...$vals, $slug]);
        }
        self::$cache = null;
        $set = fn(array $kv) => (self::$cache = null) ?? App::$db->prepare('UPDATE cas SET ' . implode(', ', array_map(fn($k) => "$k = ?", array_keys($kv)))
            . ' WHERE slug = ?')->execute([...array_values($kv), $slug]);
        try {
            $agent = App::agent();
            $step('Sleutel en CSR maken in een nieuwe CA-container');
            $prep = $agent->call('ca/prepare', ['ca' => $slug, 'cn' => $name, 'key_type' => $key], 300);
            $set(['port' => (int)$prep['port']]);

            $step('Root CA tijdelijk openen en het intermediate laten tekenen (met de name constraints)');
            $ica = Pki::signIntermediate((string)$prep['csr'], $pass, $vaultKey, $nc, $days);
            $set(['cert_pem' => $ica]);

            $step('Provisioners, templates en ca.json maken');
            $ca = new StepCa(self::url($slug), App::$data . '/public/root.crt.pem', self::provDir($slug));
            $jwks = [];
            foreach ([...array_keys(StepCa::PROVISIONERS), 'tpl'] as $kind) {
                $jwks[$kind] = $ca->createProvisionerKey($kind);
            }
            Pki::writePublic("intermediate-$slug.crt.pem", $ica);
            Pki::writePublic("intermediate-$slug.crt", Crypto::pemToDer($ica));

            $step('step-ca starten en controleren');
            $agent->call('ca/install', ['ca' => $slug,
                'ca_json' => StepCa::caJson(['ica_days' => (string)$days, 'fqdn' => $host] + $s, $jwks, $slug),
                'templates' => StepCa::templates($s['org'], App::publishBase() . "/crl/ica-$slug.crl"),
                'root_pem' => Crypto::cleanPem($s['root_pem']), 'intermediate_pem' => $ica], 300);
            $set(['state' => 'active']);
        } catch (\Throwable $e) {
            $set(['state' => 'error', 'error' => mb_substr($e->getMessage(), 0, 1000)]);
            App::audit('intermediate_deploy_failed', "$slug: " . $e->getMessage());
            throw $e;
        }
        App::audit('intermediate_deployed', "$slug $name ($nc) " . Crypto::certInfo($ica)['sha256']);
        return self::get($slug);
    }

    /** Mislukte uitrol uit de lijst halen (een actieve CA kan niet weg: zijn certificaten moeten intrekbaar blijven). */
    public static function forget(string $slug): void
    {
        self::$cache = null;
        $st = App::$db->prepare("DELETE FROM cas WHERE slug = ? AND state <> 'active'");
        $st->execute([$slug]);
        if (!$st->rowCount()) {
            throw new HttpError(409, 'Alleen een mislukte uitrol kan uit de lijst.');
        }
        App::audit('intermediate_forgotten', $slug);
    }

    /** Na het vervangen van de root: elk extra intermediate opnieuw laten tekenen (zelfde sleutel en beperkingen). */
    public static function recertifyExtras(string $pass, string $vaultKey, callable $step): void
    {
        foreach (self::all(true) as $slug => $c) {
            if ($slug === '' || !$c['info']) {
                continue;
            }
            $step("Intermediate {$c['name']} opnieuw laten tekenen door de nieuwe root");
            $agent = App::agent();
            $csr = $agent->call('ca/recert-csr', ['ca' => $slug])['csr'];
            $nc = self::constraintString($c['nc']['dns'], $c['nc']['ip'], $c['nc']['excl_dns'], $c['nc']['excl_ip']);
            $days = max(30, (int)floor(($c['info']['not_after'] - time()) / 86400));
            $ica = Pki::signIntermediate($csr, $pass, $vaultKey, $nc, $days);
            $agent->call('ca/recertify', ['ca' => $slug, 'root_pem' => App::setting('root_pem'), 'intermediate_pem' => $ica], 300);
            App::$db->prepare('UPDATE cas SET cert_pem = ? WHERE slug = ?')->execute([$ica, $slug]);
            self::$cache = null;
            Pki::writePublic("intermediate-$slug.crt.pem", $ica);
            Pki::writePublic("intermediate-$slug.crt", Crypto::pemToDer($ica));
            $oldFp = $c['info']['sha256'];
            $upd = App::$db->prepare('UPDATE requests SET chain_pem = ? WHERE id = ?');
            $sel = App::$db->prepare("SELECT id, chain_pem FROM requests WHERE ca = ? AND chain_pem IS NOT NULL AND chain_pem <> ''");
            $sel->execute([$slug]);
            foreach ($sel as $r) {
                try {
                    if (Crypto::certInfo(Crypto::cleanPem((string)$r['chain_pem']))['sha256'] === $oldFp) {
                        $upd->execute([trim($ica) . "\n", $r['id']]);
                    }
                } catch (\Throwable) {
                }
            }
            App::audit('intermediate_recertified', "$slug " . Crypto::certInfo($ica)['sha256']);
        }
    }
}
