<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Stelt downloads samen: certificaat, intermediate, root en eventueel de privésleutel (uit de sleutelkluis),
 * in PEM, PFX en/of DER. Eén bestand gaat direct, meerdere gaan in één ZIP.
 */
final class Bundle
{
    /** Schuifjes en hun standaardstand (advies: cert + intermediate, root uit, PEM samengevoegd). */
    public const OPTIONS = ['crt' => true, 'ica' => true, 'root' => false, 'key' => true,
        'pem' => true, 'pfx' => false, 'der' => false, 'merge' => true, 'keyenc' => false];

    public const MAX_BULK = 200;

    public static function options(bool $keyAllowed): array
    {
        $o = [];
        foreach (array_keys(self::OPTIONS) as $k) {
            $o[$k] = isset($_POST[$k]) && $_POST[$k] !== '0';
        }
        if (!$keyAllowed) {
            $o['key'] = $o['keyenc'] = false;
        }
        if (!$o['crt'] && !$o['ica'] && !$o['root'] && !$o['key']) {
            throw new HttpError(400, 'Kies minstens één onderdeel (certificaat, intermediate, root of sleutel).');
        }
        if (!$o['pem'] && !$o['pfx'] && !$o['der']) {
            throw new HttpError(400, 'Kies minstens één formaat (PEM, PFX of DER).');
        }
        if ($o['key'] && !$o['pem'] && !$o['pfx']) {
            throw new HttpError(400, 'De privésleutel kan alleen als PEM of in een PFX; DER bevat alleen certificaten.');
        }
        if ($o['key'] && $o['pfx'] && !$o['crt']) {
            throw new HttpError(400, 'Een PFX met sleutel heeft ook het certificaat nodig. Zet "Certificaat" aan.');
        }
        return $o;
    }

    public static function safeName(string $cn): string
    {
        return trim(preg_replace('/[^A-Za-z0-9._-]+/', '_', $cn), '._') ?: 'certificaat';
    }

    /**
     * @return array<string,string> bestandsnaam => inhoud
     */
    public static function files(string $name, string $certPem, ?string $keyPem, string $password, array $o): array
    {
        $cert = Crypto::cleanPem($certPem);
        $ica = Crypto::cleanPem((string)Pki::publicFile('intermediate.crt.pem'));
        $root = Crypto::cleanPem((string)Pki::publicFile('root.crt.pem'));
        $sel = array_filter(['crt' => $o['crt'] ? $cert : null, 'ica' => $o['ica'] ? $ica : null, 'root' => $o['root'] ? $root : null]);
        $label = ['crt' => $name, 'ica' => 'intermediate-ca', 'root' => 'root-ca'];
        $f = [];

        if ($o['pem']) {
            if ($o['merge'] && count($sel) > 1) {
                $f[isset($sel['crt']) ? "$name.fullchain.pem" : 'chain.pem'] = implode('', $sel);
            } else {
                foreach ($sel as $k => $pem) {
                    $f[$label[$k] . ($k === 'crt' ? '.crt.pem' : '.pem')] = $pem;
                }
            }
            if ($o['key'] && $keyPem !== null) {
                $f["$name.key.pem"] = $o['keyenc'] ? self::encryptKey($keyPem, $password) : $keyPem;
            }
        }
        if ($o['pfx']) {
            $extra = array_values(array_filter([$o['ica'] ? $ica : null, $o['root'] ? $root : null]));
            if ($o['key'] && $keyPem !== null) {
                $f["$name.pfx"] = Crypto::pfx($cert, $keyPem, $extra, $password, $name);
            } elseif ($sel) {
                $f[(isset($sel['crt']) ? $name : 'ca-certificaten') . '.pfx'] = self::certOnlyPfx(array_values($sel), $password);
            }
        }
        if ($o['der']) {
            foreach ($sel as $k => $pem) {
                $f[$label[$k] . '.cer'] = Crypto::pemToDer($pem);
            }
        }
        return $f;
    }

    public static function readme(string $title, array $names, bool $withKey): string
    {
        $desc = [
            '.fullchain.pem' => 'certificaat + gekozen CA-certificaten (nginx, Home Assistant, Caddy)',
            'chain.pem' => 'CA-certificaten (intermediate/root)',
            '.crt.pem' => 'certificaat (PEM)',
            '.key.pem' => 'privesleutel - bewaar veilig (chmod 600)',
            '.pfx' => 'PKCS#12 voor Windows/IIS (AES-256), wachtwoord = het gekozen PFX-wachtwoord',
            '.cer' => 'certificaat in DER-formaat (macOS, Java, apparaten)',
            '.pem' => 'CA-certificaat (PEM)',
        ];
        $t = "Rz//PKI - $title\r\n\r\n";
        foreach ($names as $n) {
            if ($n === 'LEESMIJ.txt') {
                continue;
            }
            $d = '';
            foreach ($desc as $suffix => $text) {
                if (str_ends_with($n, $suffix)) {
                    $d = $text;
                    break;
                }
            }
            $t .= str_pad($n, 42) . " $d\r\n";
        }
        if ($withKey) {
            $t .= "\r\nDe privesleutel blijft versleuteld in de Rz//PKI-sleutelkluis en is opnieuw te downloaden.\r\n"
                . "Bewaar dit bestand veilig en verwijder het als je het niet meer nodig hebt.\r\n";
        }
        return $t;
    }

    /** Eén bestand direct, meerdere als ZIP (met LEESMIJ). */
    public static function send(array $files, string $zipName, string $title, bool $withKey): never
    {
        header('Cache-Control: no-store');
        if (count($files) === 1) {
            $n = array_key_first($files);
            App::download($files[$n], $n, self::mime($n));
        }
        $files['LEESMIJ.txt'] = self::readme($title, array_keys($files), $withKey);
        App::download(Crypto::zip($files), $zipName, 'application/zip');
    }

    public static function mime(string $name): string
    {
        return match (true) {
            str_ends_with($name, '.pfx') => 'application/x-pkcs12',
            str_ends_with($name, '.cer') => 'application/pkix-cert',
            str_ends_with($name, '.zip') => 'application/zip',
            default => 'application/x-pem-file',
        };
    }

    /** PKCS#8, AES-256-CBC, met het gekozen wachtwoord. */
    private static function encryptKey(string $keyPem, string $password): string
    {
        $k = openssl_pkey_get_private($keyPem);
        if ($k === false || !openssl_pkey_export($k, $out, $password, ['encrypt_key_cipher' => OPENSSL_CIPHER_AES_256_CBC])) {
            throw new \RuntimeException('Sleutel versleutelen mislukt');
        }
        return $out;
    }

    /** PFX met alleen certificaten (geen sleutel), via de openssl-CLI. */
    private static function certOnlyPfx(array $pems, string $password): string
    {
        $tmp = tempnam(sys_get_temp_dir(), 'rzp');
        file_put_contents($tmp, implode('', $pems));
        $env = ['RZPKI_PFX_PW' => $password, 'PATH' => getenv('PATH') ?: '/usr/bin:/bin'];
        $p = proc_open(['openssl', 'pkcs12', '-export', '-nokeys', '-in', $tmp, '-certpbe', 'AES-256-CBC',
            '-macalg', 'sha256', '-passout', 'env:RZPKI_PFX_PW'], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $env);
        $out = $p ? stream_get_contents($pipes[1]) : '';
        $err = $p ? stream_get_contents($pipes[2]) : '';
        $rc = $p ? proc_close($p) : 1;
        unlink($tmp);
        if ($rc !== 0 || $out === '') {
            throw new \RuntimeException('PFX maken mislukt: ' . trim($err));
        }
        return $out;
    }
}
