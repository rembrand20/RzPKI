<?php
declare(strict_types=1);

namespace RzPKI;

/** Sleutels, CSR's, certificaten, PFX. */
final class Crypto
{
    public const KEY_TYPES = ['rsa2048' => 'RSA 2048', 'rsa3072' => 'RSA 3072', 'rsa4096' => 'RSA 4096',
        'ec256' => 'ECDSA P-256', 'ec384' => 'ECDSA P-384'];

    public static function genKey(string $type): \OpenSSLAsymmetricKey
    {
        $opts = match ($type) {
            'rsa2048', 'rsa3072', 'rsa4096' => ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => (int)substr($type, 3)],
            'ec256' => ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'],
            'ec384' => ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1'],
            default => throw new HttpError(400, 'Onbekend sleuteltype'),
        };
        $k = openssl_pkey_new($opts);
        if (!$k) {
            throw new \RuntimeException('Sleutel genereren mislukt');
        }
        return $k;
    }

    /**
     * Splits SAN-invoer in DNS-namen, IP's en e-mailadressen.
     * @return array{dns: string[], ip: string[], email: string[]}
     */
    public static function parseSans(string $text): array
    {
        $out = ['dns' => [], 'ip' => [], 'email' => []];
        foreach (preg_split('/[\s,;]+/', strtolower(trim($text)), -1, PREG_SPLIT_NO_EMPTY) as $t) {
            if (filter_var($t, FILTER_VALIDATE_IP)) {
                $out['ip'][] = $t;
            } elseif (filter_var($t, FILTER_VALIDATE_EMAIL)) {
                $out['email'][] = $t;
            } elseif (preg_match('/^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $t)) {
                $out['dns'][] = $t;
            } else {
                throw new HttpError(400, "Ongeldige SAN: $t");
            }
        }
        foreach ($out as $k => $v) {
            $out[$k] = array_values(array_unique($v));
        }
        return $out;
    }

    public static function flatSans(array $s): array
    {
        return array_merge($s['dns'], $s['ip'], $s['email']);
    }

    public static function buildCsr(\OpenSSLAsymmetricKey $key, string $cn, string $org, array $sans): string
    {
        $alt = [];
        foreach ($sans['dns'] as $d) {
            $alt[] = "DNS:$d";
        }
        foreach ($sans['ip'] as $i) {
            $alt[] = "IP:$i";
        }
        foreach ($sans['email'] as $m) {
            $alt[] = "email:$m";
        }
        $cfg = tempnam(sys_get_temp_dir(), 'csr');
        file_put_contents($cfg, "[req]\ndistinguished_name=dn\nreq_extensions=ext\n[dn]\n[ext]\n"
            . ($alt ? 'subjectAltName=' . implode(',', $alt) . "\n" : ''));
        $dn = ['commonName' => $cn];
        if ($org !== '') {
            $dn['organizationName'] = $org;
        }
        $csr = openssl_csr_new($dn, $key, ['config' => $cfg, 'digest_alg' => 'sha256', 'req_extensions' => 'ext']);
        unlink($cfg);
        if (!$csr) {
            throw new \RuntimeException('CSR maken mislukt: ' . openssl_error_string());
        }
        openssl_csr_export($csr, $out);
        return $out;
    }

    /** Lees CN, SAN's en sleuteltype uit een CSR (PEM). */
    public static function csrInfo(string $pem): array
    {
        $pem = trim(str_replace('NEW CERTIFICATE REQUEST', 'CERTIFICATE REQUEST', $pem)) . "\n";
        $subj = @openssl_csr_get_subject($pem, true);
        if ($subj === false) {
            throw new HttpError(400, 'Dit is geen geldige CSR (PEM verwacht).');
        }
        $pk = openssl_pkey_get_details(openssl_csr_get_public_key($pem));
        $key = match ($pk['type']) {
            OPENSSL_KEYTYPE_RSA => 'RSA ' . $pk['bits'],
            OPENSSL_KEYTYPE_EC => 'EC ' . ($pk['ec']['curve_name'] ?? ''),
            default => 'onbekend',
        };
        // PHP kan geen extensies uit een CSR lezen; gebruik de openssl CLI
        $p = proc_open(['openssl', 'req', '-noout', '-text', '-reqopt', 'no_pubkey,no_sigdump'], [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
        fwrite($pipes[0], $pem);
        fclose($pipes[0]);
        $txt = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($p);
        $sans = ['dns' => [], 'ip' => [], 'email' => []];
        $sanLine = preg_match('/Subject Alternative Name:[^\n]*\n\s*([^\n]+)/', (string)$txt, $mm) ? $mm[1] : '';
        foreach (preg_split('/\s*,\s*/', $sanLine) as $part) {
            if (preg_match('/^DNS:(.+)$/', trim($part), $m)) {
                $sans['dns'][] = strtolower($m[1]);
            } elseif (preg_match('/^IP Address:(.+)$/', trim($part), $m)) {
                $sans['ip'][] = $m[1];
            } elseif (preg_match('/^email:(.+)$/', trim($part), $m)) {
                $sans['email'][] = strtolower($m[1]);
            }
        }
        $cn = $subj['CN'] ?? '';
        return ['pem' => $pem, 'cn' => is_array($cn) ? $cn[0] : $cn, 'subject' => $subj, 'sans' => $sans, 'key' => $key];
    }

    /** Handtekening, algoritme, vingerafdruk van de publieke sleutel en de leesbare inhoud van een CSR. */
    public static function csrDetails(string $pem): array
    {
        $run = function (array $args) use ($pem): array {
            $p = proc_open(['openssl', 'req', '-noout', ...$args], [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
            fwrite($pipes[0], $pem);
            fclose($pipes[0]);
            $out = (string)stream_get_contents($pipes[1]);
            $err = (string)stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            return [proc_close($p), $out . $err];
        };
        [$code, $v] = $run(['-verify']);
        [, $text] = $run(['-text']);
        $text = (string)preg_replace('/^(\s*)(Modulus|pub|Signature Value):\n( +[0-9a-f:]+\n)+/mi', '$1$2: …' . "\n", $text);
        $sha = '';
        $pub = @openssl_csr_get_public_key($pem);
        if ($pub && ($d = openssl_pkey_get_details($pub)) && preg_match('/-----BEGIN PUBLIC KEY-----(.+)-----END PUBLIC KEY-----/s', $d['key'], $m)) {
            $sha = strtoupper(implode(':', str_split(hash('sha256', (string)base64_decode(preg_replace('/\s+/', '', $m[1]))), 2)));
        }
        return [
            'sig_ok' => $code === 0 && preg_match('/verify OK/i', $v) === 1,
            'sigalg' => preg_match('/Signature Algorithm:\s*(\S+)/', $text, $mm) ? $mm[1] : '',
            'pub_sha256' => $sha,
            'text' => trim(mb_substr($text, 0, 20000)),
        ];
    }

    public static function certInfo(string $pem): array
    {
        $x = openssl_x509_parse($pem);
        if (!$x) {
            throw new \RuntimeException('Ongeldig certificaat');
        }
        $san = $x['extensions']['subjectAltName'] ?? '';
        return [
            'cn' => $x['subject']['CN'] ?? '',
            'subject' => $x['name'] ?? '',
            'issuer' => implode(', ', array_map(fn($k, $v) => "$k=" . (is_array($v) ? implode('+', $v) : $v),
                array_keys($x['issuer']), $x['issuer'])),
            'serial_hex' => strtolower(ltrim($x['serialNumberHex'] ?? '', '0')) ?: '0',
            'not_before' => $x['validFrom_time_t'], 'not_after' => $x['validTo_time_t'],
            'san' => $san, 'eku' => $x['extensions']['extendedKeyUsage'] ?? '',
            'sha256' => strtoupper(implode(':', str_split(openssl_x509_fingerprint($pem, 'sha256'), 2))),
        ];
    }

    /**
     * Welke SAN's vallen buiten de name constraints van dit CA-certificaat? Browsers weigeren zulke certificaten.
     * @param array{dns: string[], ip: string[], email: string[]} $sans
     * @return string[] namen die niet mogen
     */
    public static function nameConstraintViolations(string $caPem, array $sans): array
    {
        $x = openssl_x509_parse($caPem);
        $nc = $x['extensions']['nameConstraints'] ?? '';
        if ($nc === '') {
            return [];
        }
        $rules = ['Permitted' => ['DNS' => [], 'IP' => []], 'Excluded' => ['DNS' => [], 'IP' => []]];
        $sect = null;
        foreach (preg_split('/\R/', $nc) as $line) {
            $line = trim($line);
            if (preg_match('/^(Permitted|Excluded):$/', $line, $m)) {
                $sect = $m[1];
            } elseif ($sect && preg_match('/^(DNS|IP):(.+)$/', $line, $m)) {
                $rules[$sect][$m[1]][] = strtolower($m[2]);
            }
        }
        $dnsMatch = function (string $name, string $c): bool {
            return str_starts_with($c, '.') ? str_ends_with($name, $c) : ($name === $c || str_ends_with($name, '.' . $c));
        };
        $ipMatch = function (string $ip, string $c): bool {
            [$net, $mask] = array_pad(explode('/', $c, 2), 2, '');
            $a = @inet_pton($ip);
            $n = @inet_pton($net);
            $mk = @inet_pton($mask);
            if ($a === false || $n === false || $mk === false || strlen($a) !== strlen($n) || strlen($n) !== strlen($mk)) {
                return false;
            }
            return ($a & $mk) === ($n & $mk);
        };
        $bad = [];
        foreach (['DNS' => $sans['dns'], 'IP' => $sans['ip']] as $type => $names) {
            $match = $type === 'DNS' ? $dnsMatch : $ipMatch;
            foreach ($names as $name) {
                $name = strtolower($name);
                $any = fn(array $list) => (bool)array_filter($list, fn($c) => $match($name, $c));
                $permitted = $rules['Permitted'][$type];
                if (($permitted && !$any($permitted)) || $any($rules['Excluded'][$type])) {
                    $bad[] = $name;
                }
            }
        }
        return $bad;
    }

    public static function derToPem(string $der): string
    {
        return "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END CERTIFICATE-----\n";
    }

    public static function pemToDer(string $pem): string
    {
        // Alleen het eerste certificaatblok; tekst ervoor of erna (bijv. "Certificate: Data: ...") negeren.
        if (!preg_match('/-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----/s', $pem, $m)) {
            throw new \RuntimeException('Geen PEM-certificaat gevonden');
        }
        $der = base64_decode(preg_replace('/\s+/', '', $m[1]), true);
        if ($der === false || $der === '') {
            throw new \RuntimeException('PEM-certificaat is geen geldige base64');
        }
        return $der;
    }

    /** Alleen de certificaatblokken, zonder tekstweergave eromheen. */
    public static function cleanPem(string $text): string
    {
        $blocks = self::splitPems($text);
        if (!$blocks) {
            throw new \RuntimeException('Geen PEM-certificaat gevonden');
        }
        return implode('', $blocks);
    }

    public static function splitPems(string $text): array
    {
        preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', $text, $m);
        return array_map(fn($p) => $p . "\n", $m[0]);
    }

    public static function pfx(string $certPem, string $keyPem, array $chain, string $password, string $name): string
    {
        $ok = openssl_pkcs12_export($certPem, $out, $keyPem, $password, ['extracerts' => $chain, 'friendly_name' => $name]);
        if (!$ok) {
            throw new \RuntimeException('PFX maken mislukt');
        }
        return $out;
    }

    /**
     * Versleutel een privésleutel met het wachtwoord van de aanvrager (Argon2id + XSalsa20-Poly1305).
     * Het wachtwoord wordt nergens bewaard; zonder wachtwoord is de sleutel onleesbaar.
     */
    public static function sealKey(string $keyPem, string $password): string
    {
        $salt = random_bytes(SODIUM_CRYPTO_PWHASH_SALTBYTES);
        $k = sodium_crypto_pwhash(SODIUM_CRYPTO_SECRETBOX_KEYBYTES, $password, $salt,
            SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE, SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE * 2,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13);
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ct = sodium_crypto_secretbox($keyPem, $nonce, $k);
        sodium_memzero($k);
        return json_encode(['v' => 1, 'kdf' => 'argon2id', 'ops' => SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE,
            'mem' => SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE * 2, 'salt' => base64_encode($salt),
            'nonce' => base64_encode($nonce), 'ct' => base64_encode($ct)]);
    }

    /** @return string|null de sleutel (PEM), of null bij een verkeerd wachtwoord */
    public static function openKey(string $blob, string $password): ?string
    {
        $j = json_decode($blob, true);
        if (!is_array($j) || ($j['v'] ?? 0) !== 1) {
            throw new \RuntimeException('Versleutelde sleutel is beschadigd');
        }
        $k = sodium_crypto_pwhash(SODIUM_CRYPTO_SECRETBOX_KEYBYTES, $password, base64_decode($j['salt']),
            (int)$j['ops'], (int)$j['mem'], SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13);
        $pem = sodium_crypto_secretbox_open(base64_decode($j['ct']), base64_decode($j['nonce']), $k);
        sodium_memzero($k);
        return $pem === false ? null : $pem;
    }

    /** Minimale ZIP (zonder compressie) zodat er geen zip-extensie nodig is. @param array<string,string> $files */
    public static function zip(array $files): string
    {
        $out = '';
        $central = '';
        $t = getdate();
        $dosTime = ($t['hours'] << 11) | ($t['minutes'] << 5) | intdiv($t['seconds'], 2);
        $dosDate = (($t['year'] - 1980) << 9) | ($t['mon'] << 5) | $t['mday'];
        foreach ($files as $name => $data) {
            $crc = crc32($data);
            $len = strlen($data);
            $offset = strlen($out);
            $out .= pack('VvvvvvVVVvv', 0x04034b50, 20, 0x0800, 0, $dosTime, $dosDate, $crc, $len, $len, strlen($name), 0)
                . $name . $data;
            $central .= pack('VvvvvvvVVVvvvvvVV', 0x02014b50, 0x0314, 20, 0x0800, 0, $dosTime, $dosDate, $crc, $len, $len,
                strlen($name), 0, 0, 0, 0, 0o100600 << 16, $offset) . $name;
        }
        return $out . $central . pack('VvvvvVVv', 0x06054b50, 0, 0, count($files), count($files), strlen($central),
            strlen($out), 0);
    }

    /** Decimaal (step-ca DB-sleutel) -> hex, zonder bcmath/gmp. */
    public static function decToHex(string $dec): string
    {
        $hex = '';
        while ($dec !== '0' && $dec !== '') {
            $rem = 0;
            $q = '';
            foreach (str_split($dec) as $d) {
                $cur = $rem * 10 + (int)$d;
                $q .= intdiv($cur, 16);
                $rem = $cur % 16;
            }
            $hex = dechex($rem) . $hex;
            $dec = ltrim($q, '0');
        }
        return $hex === '' ? '0' : $hex;
    }

    public static function hexToDec(string $hex): string
    {
        $dec = '0';
        foreach (str_split(strtolower($hex)) as $h) {
            $carry = hexdec($h);
            $res = '';
            foreach (array_reverse(str_split($dec)) as $d) {
                $v = (int)$d * 16 + $carry;
                $res = ($v % 10) . $res;
                $carry = intdiv($v, 10);
            }
            while ($carry > 0) {
                $res = ($carry % 10) . $res;
                $carry = intdiv($carry, 10);
            }
            $dec = ltrim($res, '0') ?: '0';
        }
        return $dec;
    }
}
