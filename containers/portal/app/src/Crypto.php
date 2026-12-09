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

    public static function derToPem(string $der): string
    {
        return "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END CERTIFICATE-----\n";
    }

    public static function pemToDer(string $pem): string
    {
        return base64_decode(preg_replace('/-----[A-Z ]+-----|\s/', '', $pem));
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
