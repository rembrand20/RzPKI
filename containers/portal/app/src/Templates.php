<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Certificaattemplates: alles wat bepaalt hoe een certificaat eruitziet en wie het mag aanvragen.
 *
 * Uitgifte loopt via één step-ca-provisioner ("portal-templates"). Het portal controleert elke aanvraag tegen
 * het template en geeft onderwerp, (extended) key usage en AIA mee in het token; het step-ca-template neemt die
 * over. SAN's komen altijd uit de CSR (step-ca controleert dat ze gelijk zijn aan het token) en isCA staat vast
 * op false. Zo is een template maken of wijzigen mogelijk zonder de CA te herstarten.
 */
final class Templates
{
    public const EKU = [
        'serverAuth' => 'Serverauthenticatie (TLS-server)',
        'clientAuth' => 'Clientauthenticatie (mTLS, VPN, 802.1X)',
        'codeSigning' => 'Code signing',
        'emailProtection' => 'E-mail beveiligen (S/MIME)',
        'timeStamping' => 'Tijdstempel',
    ];
    public const EXPORT = [
        'vault' => 'In de sleutelkluis, herhaald te downloaden',
        'once' => 'Eenmalig downloaden, daarna van de server gewist',
        'none' => 'Niet op de server (alleen eigen CSR / CLI)',
    ];
    public const KEY_SOURCE = ['both' => 'Portal of eigen CSR', 'portal' => 'Alleen door het portal', 'csr' => 'Alleen eigen CSR'];
    /** Sleuteltype => wat Crypto::csrInfo() teruggeeft */
    public const KEY_CSR = ['rsa2048' => 'RSA 2048', 'rsa3072' => 'RSA 3072', 'rsa4096' => 'RSA 4096',
        'ec256' => 'EC prime256v1', 'ec384' => 'EC secp384r1'];
    public const DL = ['crt', 'ica', 'root', 'pem', 'pfx', 'der', 'merge'];

    /** Lege/standaard configuratie; elk template wordt hiermee aangevuld. */
    public static function blank(): array
    {
        return [
            'slug' => '', 'name' => '', 'description' => '', 'active' => true,
            'roles' => ['requester', 'approver', 'admin'], 'allow_users' => [], 'deny_users' => [],
            'approval' => 'manual',
            'days' => 365, 'max_days' => 365, 'warn_days' => 30,
            'eku' => ['serverAuth'],
            'san' => ['dns' => true, 'ip' => true, 'email' => false, 'required' => true, 'cn_as_san' => true, 'wildcard' => false],
            'restrict_domains' => false, 'domains' => [],
            'subject' => ['o' => '', 'ou' => '', 'c' => '', 'l' => '', 'st' => ''],
            'key_types' => ['rsa2048', 'rsa3072', 'rsa4096', 'ec256', 'ec384'], 'key_default' => 'rsa3072',
            'key_source' => 'both', 'export' => 'vault', 'win_noexport' => false, 'aia' => true,
            'dl' => ['crt' => true, 'ica' => true, 'root' => false, 'pem' => true, 'pfx' => false, 'der' => false, 'merge' => true],
        ];
    }

    /** De zes starttemplates; web/client/code nemen de geldigheid van de oude typen over. */
    public static function starters(): array
    {
        $s = App::settings();
        $fq = strtolower($s['fqdn']);
        $dom = substr_count($fq, '.') >= 2 ? substr($fq, strpos($fq, '.') + 1) : $fq;
        $d = $dom !== '' && $dom !== 'localhost' ? [$dom] : [];
        $b = self::blank();
        $mk = fn(array $x) => array_replace_recursive($b, $x);
        $nodl = ['crt' => true, 'ica' => true, 'root' => false, 'pem' => false, 'pfx' => true, 'der' => false, 'merge' => true];
        return [
            $mk(['slug' => 'web', 'name' => 'Webserver', 'description' => 'TLS voor websites en webinterfaces (nginx, Caddy, NAS, Proxmox).',
                'days' => (int)$s['web_days'], 'max_days' => max(397, (int)$s['web_days']), 'eku' => ['serverAuth', 'clientAuth'],
                'restrict_domains' => (bool)$d, 'domains' => $d, 'key_default' => 'rsa3072']),
            $mk(['slug' => 'machine', 'name' => 'Machine', 'description' => 'Windows-pc\'s en servers: server + client (802.1X, VPN, RDP). PFX, niet-exporteerbaar importeren.',
                'days' => 730, 'max_days' => 730, 'eku' => ['serverAuth', 'clientAuth'], 'restrict_domains' => (bool)$d, 'domains' => $d,
                'key_types' => ['rsa2048', 'rsa3072', 'rsa4096'], 'key_default' => 'rsa2048', 'win_noexport' => true, 'dl' => $nodl]),
            $mk(['slug' => 'client', 'name' => 'Gebruiker / client', 'description' => 'Clientcertificaat voor een persoon of apparaat (mTLS, VPN).',
                'days' => (int)$s['client_days'], 'max_days' => max(730, (int)$s['client_days']), 'eku' => ['clientAuth'],
                'san' => ['dns' => true, 'ip' => false, 'email' => true, 'required' => false, 'cn_as_san' => false],
                'key_default' => 'ec256', 'dl' => $nodl]),
            $mk(['slug' => 'code', 'name' => 'Code signing', 'description' => 'PowerShell-scripts en programma\'s ondertekenen (Authenticode).',
                'days' => (int)$s['code_days'], 'max_days' => max(1095, (int)$s['code_days']), 'eku' => ['codeSigning'],
                'san' => ['dns' => false, 'ip' => false, 'email' => true, 'required' => false, 'cn_as_san' => false],
                'key_types' => ['rsa3072', 'rsa4096', 'ec256', 'ec384'], 'key_default' => 'rsa3072', 'dl' => $nodl]),
            $mk(['slug' => 'smime', 'name' => 'E-mail (S/MIME)', 'description' => 'E-mail ondertekenen en versleutelen (Outlook, Thunderbird, Apple Mail).',
                'days' => 730, 'max_days' => 1095, 'eku' => ['emailProtection', 'clientAuth'],
                'san' => ['dns' => false, 'ip' => false, 'email' => true, 'required' => true, 'cn_as_san' => true],
                'key_types' => ['rsa2048', 'rsa3072', 'rsa4096'], 'key_default' => 'rsa3072', 'dl' => $nodl]),
            $mk(['slug' => 'iot', 'name' => 'Home Assistant / IoT', 'description' => 'Home Assistant, ESPHome, MQTT-brokers en andere apparaten: PEM-bestanden, EC-sleutel.',
                'days' => 730, 'max_days' => 825, 'eku' => ['serverAuth', 'clientAuth'], 'restrict_domains' => (bool)$d, 'domains' => $d,
                'key_types' => ['rsa2048', 'rsa3072', 'ec256', 'ec384'], 'key_default' => 'ec256']),
        ];
    }

    /** Starttemplates aanmaken als er nog geen templates zijn (bij de migratie). */
    public static function seed(): void
    {
        if ((int)App::$db->query('SELECT COUNT(*) FROM templates')->fetchColumn() > 0) {
            return;
        }
        $i = 0;
        foreach (self::starters() as $t) {
            self::insert($t, ++$i * 10);
        }
    }

    private static function insert(array $t, int $sort): int
    {
        App::$db->prepare('INSERT INTO templates(slug, name, cfg, active, sort, created_at, updated_at) VALUES(?,?,?,?,?,?,?)')
            ->execute([$t['slug'], $t['name'], json_encode($t), $t['active'] ? 1 : 0, $sort, time(), time()]);
        return (int)App::$db->lastInsertId();
    }

    private static function row(array $r): array
    {
        $t = array_replace_recursive(self::blank(), json_decode((string)$r['cfg'], true) ?: []);
        // lijsten niet "mergen" maar overnemen
        $raw = json_decode((string)$r['cfg'], true) ?: [];
        foreach (['roles', 'allow_users', 'deny_users', 'eku', 'domains', 'key_types'] as $k) {
            if (isset($raw[$k])) {
                $t[$k] = array_values((array)$raw[$k]);
            }
        }
        $t['id'] = (int)$r['id'];
        $t['slug'] = $r['slug'];
        $t['name'] = $r['name'];
        $t['active'] = (bool)$r['active'];
        $t['sort'] = (int)$r['sort'];
        return $t;
    }

    /** @return array<int, array> */
    public static function all(bool $activeOnly = false): array
    {
        $out = [];
        foreach (App::$db->query('SELECT * FROM templates ORDER BY sort, name') as $r) {
            if (!$activeOnly || $r['active']) {
                $out[(int)$r['id']] = self::row($r);
            }
        }
        return $out;
    }

    public static function get(int $id): ?array
    {
        $st = App::$db->prepare('SELECT * FROM templates WHERE id = ?');
        $st->execute([$id]);
        $r = $st->fetch();
        return $r ? self::row($r) : null;
    }

    public static function bySlug(string $slug): ?array
    {
        $st = App::$db->prepare('SELECT * FROM templates WHERE slug = ?');
        $st->execute([$slug]);
        $r = $st->fetch();
        return $r ? self::row($r) : null;
    }

    /** Template op id of slug (CLI/API). */
    public static function find(string|int $ref): ?array
    {
        return is_int($ref) || ctype_digit((string)$ref) ? self::get((int)$ref) : self::bySlug((string)$ref);
    }

    public static function label(string $slug): string
    {
        static $names = null;
        if ($names === null) {
            $names = [];
            try {
                foreach (App::$db->query('SELECT slug, name FROM templates') as $r) {
                    $names[$r['slug']] = $r['name'];
                }
            } catch (\Throwable) {
            }
        }
        return $names[$slug] ?? (['web' => 'Web', 'client' => 'Client', 'code' => 'Code signing'][$slug] ?? $slug);
    }

    /** Mag $u dit template gebruiken? Per rol, met uitzonderingen per gebruiker (toestaan / weigeren). */
    public static function allowed(array $t, array $u): bool
    {
        if (!$t['active']) {
            return false;
        }
        if (in_array($u['username'], $t['allow_users'], true)) {
            return true;
        }
        return in_array($u['role'], $t['roles'], true) && !in_array($u['username'], $t['deny_users'], true);
    }

    /** @return array<int, array> templates die $u mag gebruiken */
    public static function forUser(array $u): array
    {
        return array_filter(self::all(true), fn($t) => self::allowed($t, $u));
    }

    // ------------------------------------------------------------ opslaan vanuit het formulier
    /** Leest en controleert het templateformulier. */
    public static function fromPost(array $p, ?array $old = null): array
    {
        $t = self::blank();
        $str = fn(string $k, int $max = 200) => mb_substr(trim((string)($p[$k] ?? '')), 0, $max);
        $list = fn(string $k) => array_values(array_unique(array_filter(array_map('trim',
            preg_split('/[\s,;]+/', strtolower((string)($p[$k] ?? ''))) ?: []), 'strlen')));
        $t['name'] = $str('name', 64);
        $t['slug'] = strtolower($str('slug', 16));
        $t['description'] = $str('description', 300);
        $t['active'] = isset($p['active']);
        if ($t['name'] === '') {
            throw new HttpError(400, 'Geef het template een naam.');
        }
        if (!preg_match('/^[a-z0-9][a-z0-9-]{0,15}$/', $t['slug'])) {
            throw new HttpError(400, 'De code mag alleen kleine letters, cijfers en - bevatten (max. 16 tekens), bijv. "web" of "nas-intern".');
        }
        $dup = self::bySlug($t['slug']);
        if ($dup && (!$old || $dup['id'] !== $old['id'])) {
            throw new HttpError(400, "De code \"{$t['slug']}\" is al in gebruik.");
        }
        $t['roles'] = array_values(array_intersect(array_keys(App::ROLES), (array)($p['roles'] ?? [])));
        foreach (['allow_users', 'deny_users'] as $k) {
            $t[$k] = $list($k);
            foreach ($t[$k] as $un) {
                if (!App::getUser($un)) {
                    throw new HttpError(400, "Onbekende gebruiker: $un");
                }
            }
        }
        if (array_intersect($t['allow_users'], $t['deny_users'])) {
            throw new HttpError(400, 'Een gebruiker kan niet tegelijk toegestaan en geweigerd zijn.');
        }
        $t['approval'] = ($p['approval'] ?? '') === 'auto' ? 'auto' : 'manual';
        $ica = (int)App::setting('ica_days') ?: 3650;
        $t['max_days'] = (int)($p['max_days'] ?? 0);
        $t['days'] = (int)($p['days'] ?? 0);
        $t['warn_days'] = max(1, min(365, (int)($p['warn_days'] ?? 30)));
        if ($t['days'] < 1 || $t['max_days'] < 1) {
            throw new HttpError(400, 'Geldigheid moet minimaal 1 dag zijn.');
        }
        if ($t['days'] > $t['max_days']) {
            throw new HttpError(400, 'De standaardgeldigheid mag niet langer zijn dan het maximum.');
        }
        if ($t['max_days'] > $ica) {
            throw new HttpError(400, "Het maximum mag niet langer zijn dan de intermediate CA ($ica dagen).");
        }
        $t['eku'] = array_values(array_intersect(array_keys(self::EKU), (array)($p['eku'] ?? [])));
        if (!$t['eku']) {
            throw new HttpError(400, 'Kies minstens één doel (Extended Key Usage).');
        }
        foreach (array_keys($t['san']) as $k) {
            $t['san'][$k] = isset($p['san_' . $k]);
        }
        if ($t['san']['required'] && !$t['san']['dns'] && !$t['san']['ip'] && !$t['san']['email']) {
            throw new HttpError(400, 'Een SAN is verplicht, maar er is geen enkel SAN-type toegestaan.');
        }
        $t['restrict_domains'] = isset($p['restrict_domains']);
        $t['domains'] = array_map(fn($d) => ltrim($d, '*.'), $list('domains'));
        foreach ($t['domains'] as $d) {
            if (!preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $d)) {
                throw new HttpError(400, "Ongeldig domein: $d");
            }
        }
        if ($t['restrict_domains'] && !$t['domains']) {
            throw new HttpError(400, 'Domeinbeperking staat aan, maar er zijn geen domeinen ingevuld.');
        }
        foreach (array_keys($t['subject']) as $k) {
            $t['subject'][$k] = $str('subj_' . $k, 64);
        }
        if ($t['subject']['c'] !== '' && !preg_match('/^[A-Z]{2}$/', $t['subject']['c'] = strtoupper($t['subject']['c']))) {
            throw new HttpError(400, 'Land (C) is een landcode van twee letters, bijv. NL.');
        }
        foreach ($t['subject'] as $v) {
            if (str_contains($v, '/')) {
                throw new HttpError(400, 'Gebruik geen "/" in de onderwerpvelden.');
            }
        }
        $t['key_types'] = array_values(array_intersect(array_keys(Crypto::KEY_TYPES), (array)($p['key_types'] ?? [])));
        if (!$t['key_types']) {
            throw new HttpError(400, 'Kies minstens één sleuteltype.');
        }
        $t['key_default'] = in_array($p['key_default'] ?? '', $t['key_types'], true) ? $p['key_default'] : $t['key_types'][0];
        $t['key_source'] = isset(self::KEY_SOURCE[$p['key_source'] ?? '']) ? $p['key_source'] : 'both';
        $t['export'] = isset(self::EXPORT[$p['export'] ?? '']) ? $p['export'] : 'vault';
        if ($t['export'] === 'none') {
            $t['key_source'] = 'csr';
        } elseif ($t['key_source'] === 'csr') {
            $t['export'] = 'none';
        }
        $t['win_noexport'] = isset($p['win_noexport']);
        $t['aia'] = isset($p['aia']);
        foreach (self::DL as $k) {
            $t['dl'][$k] = isset($p['dl_' . $k]);
        }
        return $t;
    }

    public static function save(array $t, ?int $id): int
    {
        if ($id === null) {
            $sort = (int)App::$db->query('SELECT COALESCE(MAX(sort), 0) FROM templates')->fetchColumn() + 10;
            return self::insert($t, $sort);
        }
        App::$db->prepare('UPDATE templates SET slug = ?, name = ?, cfg = ?, active = ?, updated_at = ? WHERE id = ?')
            ->execute([$t['slug'], $t['name'], json_encode($t), $t['active'] ? 1 : 0, time(), $id]);
        return $id;
    }

    public static function inUse(int $id): int
    {
        $st = App::$db->prepare('SELECT COUNT(*) FROM requests WHERE template_id = ?');
        $st->execute([$id]);
        return (int)$st->fetchColumn();
    }

    // ------------------------------------------------------------ aanvragen controleren
    private static function domainOk(string $name, array $t): bool
    {
        if (!$t['restrict_domains']) {
            return true;
        }
        foreach ($t['domains'] as $d) {
            if ($name === $d || str_ends_with($name, '.' . $d)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Controleert een CSR (en geldigheid) tegen het template. $generated: sleutel door het portal gemaakt.
     * Geeft het aantal dagen terug.
     */
    public static function check(array $t, array $info, array $u, ?int $days, bool $generated): int
    {
        if (!self::allowed($t, $u)) {
            throw new HttpError(403, "Je mag het template \"{$t['name']}\" niet gebruiken.");
        }
        if ($generated && $t['key_source'] === 'csr') {
            throw new HttpError(400, "Bij \"{$t['name']}\" maak je de sleutel zelf (eigen CSR of de CLI); het portal bewaart hem niet.");
        }
        if (!$generated && $t['key_source'] === 'portal') {
            throw new HttpError(400, "Bij \"{$t['name']}\" maakt het portal de sleutel; een eigen CSR kan niet.");
        }
        $keyOk = array_filter($t['key_types'], fn($k) => (self::KEY_CSR[$k] ?? '') === $info['key']);
        if (!$keyOk) {
            throw new HttpError(400, "Sleuteltype {$info['key']} is niet toegestaan bij \"{$t['name']}\". Toegestaan: "
                . implode(', ', array_map(fn($k) => Crypto::KEY_TYPES[$k], $t['key_types'])) . '.');
        }
        $s = $info['sans'];
        foreach (['dns' => 'DNS-namen', 'ip' => 'IP-adressen', 'email' => 'e-mailadressen'] as $k => $l) {
            if ($s[$k] && !$t['san'][$k]) {
                throw new HttpError(400, "\"{$t['name']}\" staat geen $l als SAN toe.");
            }
        }
        if ($t['san']['required'] && !Crypto::flatSans($s)) {
            $types = implode(' of ', array_keys(array_filter(['DNS-naam' => $t['san']['dns'], 'IP-adres' => $t['san']['ip'],
                'e-mailadres' => $t['san']['email']])));
            throw new HttpError(400, "\"{$t['name']}\" heeft minimaal één SAN nodig ($types).");
        }
        foreach ($s['dns'] as $d) {
            if (str_starts_with($d, '*.') && !$t['san']['wildcard']) {
                throw new HttpError(400, "Wildcards ($d) zijn niet toegestaan bij \"{$t['name']}\".");
            }
            if (!self::domainOk(ltrim($d, '*.'), $t)) {
                throw new HttpError(400, "$d valt buiten de toegestane domeinen van \"{$t['name']}\": " . implode(', ', $t['domains']) . '.');
            }
        }
        foreach ($s['email'] as $m) {
            if (!self::domainOk(substr($m, strpos($m, '@') + 1), $t)) {
                throw new HttpError(400, "$m valt buiten de toegestane domeinen van \"{$t['name']}\": " . implode(', ', $t['domains']) . '.');
            }
        }
        $days = $days ?: $t['days'];
        if ($days < 1 || $days > $t['max_days']) {
            throw new HttpError(400, "Geldigheid bij \"{$t['name']}\": 1 tot {$t['max_days']} dagen.");
        }
        return $days;
    }

    /** Wat het portal in het token meegeeft (onderwerp, KU, EKU, AIA). */
    public static function certClaims(array $t, array $info): array
    {
        $org = $t['subject']['o'] !== '' ? $t['subject']['o'] : App::setting('org');
        $subj = ['commonName' => $info['cn'] ?: Crypto::flatSans($info['sans'])[0]];
        foreach (['organization' => $org, 'organizationalUnit' => $t['subject']['ou'], 'country' => $t['subject']['c'],
                     'locality' => $t['subject']['l'], 'province' => $t['subject']['st']] as $k => $v) {
            if ($v !== '') {
                $subj[$k] = [$v];
            }
        }
        $signOnly = !array_diff($t['eku'], ['codeSigning', 'timeStamping']);
        $ku = str_starts_with($info['key'], 'RSA') && !$signOnly ? ['digitalSignature', 'keyEncipherment'] : ['digitalSignature'];
        return ['subject' => $subj, 'keyUsage' => $ku, 'extKeyUsage' => $t['eku'],
            'aia' => $t['aia'] ? [App::publishBase() . '/ca/intermediate.crt'] : []];
    }

    /** @return array<string, int> serial => waarschuwingstermijn (dagen) van het template van de aanvraag */
    public static function warnBySerial(): array
    {
        $warn = [];
        $byId = self::all();
        $bySlug = array_column($byId, null, 'slug');
        foreach (App::$db->query("SELECT serial_hex, template_id, kind FROM requests WHERE serial_hex IS NOT NULL") as $r) {
            $t = $byId[(int)$r['template_id']] ?? $bySlug[$r['kind']] ?? null;
            if ($t) {
                $warn[$r['serial_hex']] = (int)$t['warn_days'];
            }
        }
        return $warn;
    }

    /** Lijst voor de weergave: "Server, Client" enz. */
    public static function ekuText(array $t): string
    {
        $short = ['serverAuth' => 'server', 'clientAuth' => 'client', 'codeSigning' => 'code signing',
            'emailProtection' => 'S/MIME', 'timeStamping' => 'tijdstempel'];
        return implode(' + ', array_map(fn($e) => $short[$e] ?? $e, $t['eku']));
    }
}
