<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * SSH-certificaten via step-ca (de standaard-intermediate). Gebruikerscertificaten zijn kort geldig (standaard 16 uur):
 * servers vertrouwen de user-CA en je hoeft geen authorized_keys meer te beheren. Hostcertificaten laten clients de
 * server vertrouwen zonder "fingerprint ja/nee"-vraag (@cert-authority in known_hosts).
 */
final class Ssh
{
    public const KEY_TYPES = ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa'];
    public const PRINCIPAL_RE = '/^[a-z_][a-z0-9_.-]{0,31}$/';

    public static function defaults(): array
    {
        return ['ssh_enabled' => '0', 'ssh_user_hours' => '16', 'ssh_user_max_hours' => '168', 'ssh_host_days' => '365',
            'ssh_host_max_days' => '1825', 'ssh_user_ca' => '', 'ssh_host_ca' => ''];
    }

    public static function migrate(string $ai, string $text): void
    {
        App::$db->exec("CREATE TABLE IF NOT EXISTS ssh_certs (id $ai, type VARCHAR(8) NOT NULL, key_id VARCHAR(255), principals $text,
            fingerprint VARCHAR(80), valid_before INT, requester VARCHAR(32), source VARCHAR(16), cert $text, created_at INT)");
    }

    public static function enabled(): bool
    {
        return App::setting('ssh_enabled') === '1' && App::setting('ssh_user_ca') !== '';
    }

    /** SSH-CA aanzetten: sleutels maken (eenmalig), provisioner toevoegen en step-ca herconfigureren. */
    public static function enable(string $by): void
    {
        $s = App::settings();
        if ($s['ica_installed'] !== '1') {
            throw new HttpError(409, 'Installeer eerst de intermediate CA.');
        }
        Pki::ensureCaConfig();
        App::agent()->call('ca/ssh-init', [], 120);
        $ca = App::stepCa();
        $jwks = [];
        foreach (array_keys(StepCa::PROVISIONERS) as $kind) {
            $jwks[$kind] = $ca->publicJwkFor($kind) ?? throw new \RuntimeException("Provisioner-sleutel '$kind' ontbreekt");
        }
        $jwks['tpl'] = $ca->publicJwkFor('tpl') ?? $ca->createProvisionerKey('tpl');
        $jwks['ssh'] = $ca->publicJwkFor('ssh') ?? $ca->createProvisionerKey('ssh');
        App::agent()->call('ca/configure', [
            'ca_json' => StepCa::caJson(['ssh_enabled' => '1'] + $s, $jwks),
            'templates' => StepCa::templates($s['org'], App::publishBase() . '/crl/ica.crl'),
        ], 300);
        $roots = $ca->sshRoots();
        if ($roots['user'] === '' || $roots['host'] === '') {
            throw new \RuntimeException('step-ca geeft geen SSH-sleutels terug; kijk in de logs van rzpki-ca.');
        }
        App::saveSettings(['ssh_enabled' => '1', 'ssh_user_ca' => $roots['user'], 'ssh_host_ca' => $roots['host']]);
        App::audit('ssh_enabled', 'user-CA ' . self::fingerprint($roots['user']) . ', host-CA ' . self::fingerprint($roots['host']), $by);
    }

    /** Nieuwe looptijden (uren/dagen) in step-ca zetten. */
    public static function reconfigure(): void
    {
        $s = App::settings();
        $ca = App::stepCa();
        $jwks = [];
        foreach ([...array_keys(StepCa::PROVISIONERS), 'tpl', 'ssh'] as $kind) {
            if ($j = $ca->publicJwkFor($kind)) {
                $jwks[$kind] = $j;
            }
        }
        App::agent()->call('ca/configure', ['ca_json' => StepCa::caJson($s, $jwks),
            'templates' => StepCa::templates($s['org'], App::publishBase() . '/crl/ica.crl')], 300);
    }

    /**
     * Publieke sleutel uit een authorized_keys-regel.
     * @return array{type: string, b64: string, comment: string, fp: string}
     */
    public static function parsePub(string $line): array
    {
        $line = trim(preg_replace('/\s+/', ' ', $line));
        if (!preg_match('#^([a-z0-9@.-]+) ([A-Za-z0-9+/]+={0,2})(?: (.{0,200}))?$#', $line, $m)) {
            throw new HttpError(400, 'Plak een publieke SSH-sleutel, zoals de inhoud van ~/.ssh/id_ed25519.pub.');
        }
        if (str_contains($m[1], '-cert-')) {
            throw new HttpError(400, 'Dit is al een certificaat; plak de publieke sleutel (.pub zonder -cert).');
        }
        if (!in_array($m[1], self::KEY_TYPES, true)) {
            throw new HttpError(400, "Sleuteltype {$m[1]} wordt niet ondersteund. Gebruik ed25519 (aanbevolen), ECDSA of RSA.");
        }
        $bin = base64_decode($m[2], true);
        $len = $bin !== false && strlen($bin) >= 4 ? unpack('N', $bin)[1] : 0;
        if ($bin === false || substr($bin, 4, $len) !== $m[1]) {
            throw new HttpError(400, 'De sleutel is beschadigd (type en inhoud passen niet bij elkaar).');
        }
        if ($m[1] === 'ssh-rsa' && strlen($bin) < 270) {
            throw new HttpError(400, 'RSA-sleutels moeten minimaal 2048 bits zijn.');
        }
        return ['type' => $m[1], 'b64' => $m[2], 'comment' => (string)($m[3] ?? ''), 'fp' => 'SHA256:' . rtrim(base64_encode(hash('sha256', $bin, true)), '=')];
    }

    public static function fingerprint(string $line): string
    {
        try {
            return self::parsePub($line)['fp'];
        } catch (\Throwable) {
            return '';
        }
    }

    /** @return string[] */
    public static function parseList(string $s, string $re, string $what, int $max = 20): array
    {
        $out = [];
        foreach (preg_split('/[\s,;]+/', strtolower(trim($s)), -1, PREG_SPLIT_NO_EMPTY) as $p) {
            if (!preg_match($re, $p)) {
                throw new HttpError(400, "Ongeldige $what: $p");
            }
            $out[$p] = $p;
        }
        if (count($out) > $max) {
            throw new HttpError(400, "Maximaal $max $what.");
        }
        return array_values($out);
    }

    /**
     * Gebruikerscertificaat. Gewone gebruikers krijgen alleen hun eigen gebruikersnaam als principal;
     * beheerders mogen andere principals opgeven (bijv. root, deploy).
     * @return array{cert: string, valid_before: int, principals: string[], key_id: string, fp: string}
     */
    public static function issueUser(array $u, string $pubLine, string $principals, int $hours, string $source): array
    {
        self::requireEnabled();
        $k = self::parsePub($pubLine);
        $pr = $principals !== '' && $u['role'] === 'admin'
            ? self::parseList($principals, self::PRINCIPAL_RE, 'principal(s)')
            : [strtolower($u['username'])];
        if ($principals !== '' && $u['role'] !== 'admin' && $pr !== self::parseList($principals, self::PRINCIPAL_RE, 'principal(s)')) {
            throw new HttpError(403, 'Je kunt alleen een certificaat voor je eigen gebruikersnaam krijgen (' . $u['username'] . ').');
        }
        if (!preg_match(self::PRINCIPAL_RE, $pr[0])) {
            throw new HttpError(400, "Je gebruikersnaam ({$u['username']}) is geen geldige Linux-gebruikersnaam; vraag een beheerder.");
        }
        $max = (int)App::setting('ssh_user_max_hours');
        $hours = $hours ?: (int)App::setting('ssh_user_hours');
        if ($hours < 1 || $hours > $max) {
            throw new HttpError(400, "Geldigheid: 1 tot $max uur.");
        }
        $keyId = $u['username'] . ($k['comment'] !== '' ? ' (' . mb_substr($k['comment'], 0, 60) . ')' : '');
        return self::issue('user', $k, $keyId, $pr, $hours, $u['username'], $source);
    }

    /** Hostcertificaat (alleen beheerders): hostnamen en/of IP-adressen. */
    public static function issueHost(array $u, string $pubLine, string $names, int $days, string $source): array
    {
        self::requireEnabled();
        if ($u['role'] !== 'admin') {
            throw new HttpError(403, 'Alleen beheerders kunnen hostcertificaten aanvragen.');
        }
        $k = self::parsePub($pubLine);
        $pr = self::parseList($names, '/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$|^[0-9a-f:.]+$/', 'hostnaam/-namen');
        if (!$pr) {
            throw new HttpError(400, 'Vul minstens één hostnaam in.');
        }
        $max = (int)App::setting('ssh_host_max_days');
        $days = $days ?: (int)App::setting('ssh_host_days');
        if ($days < 1 || $days > $max) {
            throw new HttpError(400, "Geldigheid: 1 tot $max dagen.");
        }
        return self::issue('host', $k, $pr[0], $pr, $days * 24, $u['username'], $source);
    }

    private static function requireEnabled(): void
    {
        if (!self::enabled()) {
            throw new HttpError(409, 'De SSH-CA staat nog niet aan (beheerder: SSH → SSH-CA aanzetten).');
        }
    }

    private static function issue(string $type, array $k, string $keyId, array $pr, int $hours, string $by, string $source): array
    {
        try {
            $crt = App::stepCa()->signSsh($k['b64'], $type, $keyId, $pr, $hours . 'h');
        } catch (\Throwable $e) {
            throw new HttpError(502, 'Tekenen mislukt: ' . $e->getMessage());
        }
        $cert = $k['type'] . '-cert-v01@openssh.com ' . $crt . ($k['comment'] !== '' ? ' ' . $k['comment'] : '');
        $until = time() + $hours * 3600;
        App::$db->prepare('INSERT INTO ssh_certs (type, key_id, principals, fingerprint, valid_before, requester, source, cert, created_at)
            VALUES (?,?,?,?,?,?,?,?,?)')->execute([$type, $keyId, json_encode($pr), $k['fp'], $until, $by, $source, $cert, time()]);
        App::audit('ssh_' . $type . '_cert', implode(',', $pr) . " · {$k['fp']} · {$hours}u via $source", $by);
        return ['cert' => $cert, 'valid_before' => $until, 'principals' => $pr, 'key_id' => $keyId, 'fp' => $k['fp'], 'type' => $type];
    }

    public static function list(?string $requester, int $limit = 100): array
    {
        $sql = 'SELECT id, type, key_id, principals, fingerprint, valid_before, requester, source, created_at FROM ssh_certs';
        $args = [];
        if ($requester !== null) {
            $sql .= ' WHERE requester = ?';
            $args[] = $requester;
        }
        $st = App::$db->prepare($sql . ' ORDER BY id DESC LIMIT ' . $limit);
        $st->execute($args);
        return array_map(fn($r) => ['principals' => json_decode((string)$r['principals'], true) ?: []] + $r, $st->fetchAll());
    }

    /** Regel voor known_hosts (clients vertrouwen alle hostcertificaten van deze CA). */
    /** Standaard hostpatroon voor known_hosts: het domein van het portal ("*.thuis.lan,thuis.lan"). */
    public static function hostPattern(): string
    {
        $dom = preg_replace('/^[^.]+\./', '', App::setting('fqdn'));
        return str_contains($dom, '.') || $dom !== App::setting('fqdn') ? '*.' . $dom . ',' . $dom : '*';
    }

    public static function knownHostsLine(string $pattern = '*'): string
    {
        return '@cert-authority ' . $pattern . ' ' . App::setting('ssh_host_ca');
    }
}
