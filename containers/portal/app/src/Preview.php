<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Voorbeeld van een aanvraag vóór het indienen: wat staat er in de CSR, wat komt er in het certificaat,
 * en voldoet het aan het template. Gebruikt dezelfde regels als het indienen (Templates::problems);
 * er wordt niets opgeslagen.
 */
final class Preview
{
    public const SUBJ = ['CN' => 'Naam (CN)', 'O' => 'Organisatie (O)', 'OU' => 'Afdeling (OU)', 'C' => 'Land (C)',
        'ST' => 'Provincie (ST)', 'L' => 'Plaats (L)', 'emailAddress' => 'E-mail', 'serialNumber' => 'Serienummer',
        'DC' => 'Domeincomponent (DC)', 'street' => 'Straat', 'postalCode' => 'Postcode', 'title' => 'Functie',
        'GN' => 'Voornaam', 'SN' => 'Achternaam', 'UID' => 'UID'];
    private const CLAIM = ['commonName' => 'CN', 'organization' => 'O', 'organizationalUnit' => 'OU', 'country' => 'C',
        'locality' => 'L', 'province' => 'ST'];

    /**
     * @param string $mode csr | generate
     * @return array{state:string, errors:list<string>, warnings:list<string>, csr:?array, cert:?array}
     *   state: empty (nog niets ingevuld), invalid (geen leesbare CSR), ok
     */
    public static function build(array $t, array $u, string $mode, array $in): array
    {
        $errors = [];
        $warnings = [];
        $csr = null;
        $days = (int)($in['days'] ?? 0) ?: null;
        if ($mode === 'csr') {
            $pem = trim((string)($in['csr'] ?? ''));
            if ($pem === '') {
                return ['state' => 'empty', 'errors' => [], 'warnings' => [], 'csr' => null, 'cert' => null];
            }
            if (strlen($pem) > 65536) {
                return ['state' => 'invalid', 'errors' => ['Dit is te groot voor een CSR.'], 'warnings' => [], 'csr' => null, 'cert' => null];
            }
            try {
                $info = Crypto::csrInfo($pem);
            } catch (\Throwable) {
                $hint = str_contains($pem, 'BEGIN CERTIFICATE-----') ? ' Dit lijkt een certificaat, geen aanvraag (CSR).'
                    : (str_contains($pem, 'PRIVATE KEY') ? ' Dit is een privésleutel! Plak die nergens; je hebt alleen de CSR nodig.' : '');
                return ['state' => 'invalid', 'errors' => ['Dit is geen leesbare CSR. Verwacht: een blok dat begint met -----BEGIN CERTIFICATE REQUEST-----.' . $hint],
                    'warnings' => [], 'csr' => null, 'cert' => null];
            }
            $d = Crypto::csrDetails($info['pem']);
            if (!$d['sig_ok']) {
                $errors[] = 'De handtekening van de CSR klopt niet: hij is beschadigd of aangepast na het maken.';
            }
            $subj = [];
            foreach ($info['subject'] as $k => $v) {
                foreach ((array)$v as $one) {
                    $subj[] = [self::SUBJ[$k] ?? $k, (string)$one, $k];
                }
            }
            $csr = ['subject' => $subj, 'sans' => $info['sans'], 'key' => self::keyName($info['key']), 'sigalg' => $d['sigalg'],
                'sig_ok' => $d['sig_ok'], 'pub_sha256' => $d['pub_sha256'], 'text' => $d['text']];
        } else {
            $cn = trim((string)($in['cn'] ?? ''));
            if ($cn === '') {
                return ['state' => 'empty', 'errors' => [], 'warnings' => [], 'csr' => null, 'cert' => null];
            }
            if (mb_strlen($cn) > 64) {
                $errors[] = 'De Common Name mag maximaal 64 tekens zijn.';
            }
            try {
                $sans = Crypto::parseSans((string)($in['sans'] ?? ''));
            } catch (HttpError $e) {
                $errors[] = $e->getMessage();
                $sans = ['dns' => [], 'ip' => [], 'email' => []];
            }
            $kt = (string)($in['key_type'] ?? $t['key_default']);
            if (!isset(Crypto::KEY_TYPES[$kt])) {
                $kt = $t['key_default'];
            }
            $info = ['cn' => $cn, 'subject' => ['CN' => $cn], 'sans' => Requests::withCnSan($t, $cn, $sans),
                'key' => Templates::KEY_CSR[$kt] ?? ''];
        }

        $flat = Crypto::flatSans($info['sans']);
        if ($info['cn'] === '' && !$flat) {
            $errors[] = 'Er staat geen naam in: geen Common Name en geen SAN.';
        }
        foreach (Templates::problems($t, $info, $u, $days, $mode !== 'csr') as [, $msg]) {
            $errors[] = $msg;
        }
        if (App::setting('ica_installed') !== '1') {
            $errors[] = 'De intermediate CA is nog niet geïnstalleerd; aanvragen kan nog niet.';
        }

        // zachte punten
        $cnName = strtolower($info['cn']);
        if ($cnName !== '' && $flat && !in_array($cnName, array_map('strtolower', $flat), true)
            && (filter_var($cnName, FILTER_VALIDATE_IP) || preg_match('/^[a-z0-9*][a-z0-9.-]*\.[a-z]{2,}$/', $cnName))) {
            $warnings[] = "De naam {$info['cn']} (CN) staat niet bij de SAN's. Browsers en de meeste apps kijken alleen naar de SAN's;"
                . ' voeg hem daar ook toe.';
        }
        if (!$flat && in_array('serverAuth', $t['eku'], true)) {
            $warnings[] = 'Er staan geen SAN\'s in. Browsers accepteren een certificaat zonder SAN niet meer.';
        }
        if (str_starts_with($info['key'], 'RSA') && (int)substr($info['key'], 4) < 2048) {
            $warnings[] = 'Deze RSA-sleutel is te kort om nog veilig te zijn.';
        }

        // het certificaat zoals het wordt uitgegeven
        $days = $days ?: (int)$t['days'];
        $issuer = '';
        $cut = false;
        $icaPem = (string)(Cas::get(Cas::forTemplate($t))['cert_pem'] ?? '');
        if (App::setting('ica_installed') === '1' && $icaPem !== '') {
            try {
                $ica = Crypto::certInfo($icaPem);
                $issuer = $ica['cn'];
                $left = (int)floor(($ica['not_after'] - time()) / 86400) - 1;
                if ($days > $left) {
                    $days = max(1, $left);
                    $cut = true;
                    $warnings[] = "De geldigheid wordt ingekort tot $days dagen, omdat de intermediate CA dan verloopt.";
                }
            } catch (\Throwable) {
            }
        }
        $claims = Templates::certClaims($t, $info + ['subject' => []]);
        $certSubj = [];
        foreach ($claims['subject'] as $k => $v) {
            $code = self::CLAIM[$k] ?? $k;
            $certSubj[] = [self::SUBJ[$code] ?? $code, is_array($v) ? implode(', ', $v) : (string)$v, $code];
        }
        // velden uit de CSR die niet (zo) in het certificaat komen
        $dropped = [];
        if ($csr) {
            $final = [];
            foreach ($certSubj as [, $v, $code]) {
                $final[$code] = $v;
            }
            foreach ($csr['subject'] as [$label, $v, $code]) {
                if (!isset($final[$code])) {
                    $dropped[] = "$label \"$v\" komt niet in het certificaat.";
                } elseif ($final[$code] !== $v) {
                    $dropped[] = "$label \"$v\" wordt \"{$final[$code]}\" (bepaald door het template).";
                }
            }
        }

        // bestaat er al een geldig certificaat met dezelfde naam?
        $existing = [];
        $name = $info['cn'] !== '' ? $info['cn'] : ($flat[0] ?? '');
        if ($name !== '') {
            foreach (Certs::all() as $c) {
                if ($c['status'] === 'valid' && strcasecmp($c['cn'], $name) === 0) {
                    $existing[] = $c;
                }
            }
            if ($existing) {
                $c = $existing[0];
                $st = App::$db->prepare("SELECT id FROM requests WHERE serial_hex = ? AND requester = ? AND status = 'issued'");
                $st->execute([$c['serial_hex'], $u['username']]);
                $rid = (int)$st->fetchColumn();
                $warnings[] = ['text' => "Er is al een geldig certificaat voor $name, geldig tot " . fmt_ts((int)$c['not_after'], false)
                    . '. Wil je dat vervangen? Gebruik dan Vernieuwen; dan blijft de geschiedenis bij elkaar.',
                    'href' => $rid ? "/requests/$rid#vernieuwen" : '', 'action' => 'Vernieuwen'];
            }
            $st = App::$db->prepare("SELECT id FROM requests WHERE status = 'pending' AND cn = ? AND requester = ? ORDER BY id DESC LIMIT 1");
            $st->execute([$name, $u['username']]);
            if ($pid = (int)$st->fetchColumn()) {
                $warnings[] = ['text' => "Je hebt al een aanvraag voor $name die wacht op goedkeuring (#$pid).", 'href' => "/requests/$pid",
                    'action' => 'Bekijken'];
            }
        }

        $cert = ['subject' => $certSubj, 'sans' => $info['sans'], 'key' => self::keyName($info['key']), 'issuer' => $issuer,
            'from' => time(), 'to' => time() + $days * 86400, 'days' => $days, 'cut' => $cut,
            'eku' => array_map(fn($e) => Templates::EKU[$e] ?? $e, $t['eku']), 'ku' => $claims['keyUsage'], 'dropped' => $dropped,
            'approval' => $t['approval']];
        return ['state' => 'ok', 'errors' => $errors, 'warnings' => $warnings, 'csr' => $csr, 'cert' => $cert];
    }

    public static function keyName(string $k): string
    {
        return match ($k) {
            'EC prime256v1' => 'ECDSA P-256',
            'EC secp384r1' => 'ECDSA P-384',
            'EC secp521r1' => 'ECDSA P-521',
            default => $k,
        };
    }
}
