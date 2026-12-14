<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Communicatie met step-ca:
 *  - JWK-provisioner sleutels (EC P-256) beheren
 *  - one-time tokens (JWT ES256) maken
 *  - CSR's laten tekenen (/1.0/sign) en certs intrekken (/1.0/revoke)
 *  - ca.json + templates genereren voor de installatie
 */
final class StepCa
{
    public const PROVISIONERS = [
        'web'    => ['name' => 'portal-web',    'label' => 'Webserver (TLS, SAN)', 'tpl' => 'web.tpl'],
        'client' => ['name' => 'portal-client', 'label' => 'Client (mTLS/VPN)',     'tpl' => 'client.tpl'],
        'code'   => ['name' => 'portal-code',   'label' => 'Code signing',          'tpl' => 'code.tpl'],
    ];
    /** Eén provisioner voor alle certificaattemplates (eigenschappen komen uit het token). */
    public const TPL = ['name' => 'portal-templates', 'tpl' => 'tpl.tpl'];
    /** Provisioner voor SSH-certificaten (gebruiker en host); alleen als de SSH-CA aan staat. */
    public const SSH = ['name' => 'portal-ssh'];
    /** Versie van ca.json/templates; hoger = het portal werkt de CA bij (Pki::ensureCaConfig). */
    public const CONFIG_V = 2;

    public function __construct(
        private string $url,          // https://rzpki-ca:9000
        private string $rootPemFile,  // voor TLS-verificatie
        private string $keyDir,       // map met provisioner-sleutels (portal-only)
    ) {}

    // ------------------------------------------------------------ helpers
    public static function b64u(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    /** Maak een nieuw provisioner-sleutelpaar; geeft publieke JWK terug. */
    public function createProvisionerKey(string $kind): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if (!$key) {
            throw new \RuntimeException('Kon EC-sleutel niet genereren');
        }
        openssl_pkey_export($key, $pem);
        if (!is_dir($this->keyDir)) {
            mkdir($this->keyDir, 0700, true);
        }
        $file = $this->keyDir . "/$kind.key";
        file_put_contents($file, $pem);
        chmod($file, 0600);
        return self::publicJwk($key);
    }

    public static function publicJwk($key): array
    {
        $d = openssl_pkey_get_details($key)['ec'];
        $x = self::b64u(str_pad($d['x'], 32, "\0", STR_PAD_LEFT));
        $y = self::b64u(str_pad($d['y'], 32, "\0", STR_PAD_LEFT));
        // RFC 7638 thumbprint: leden in lexicografische volgorde, geen spaties
        $kid = self::b64u(hash('sha256', '{"crv":"P-256","kty":"EC","x":"' . $x . '","y":"' . $y . '"}', true));
        return ['use' => 'sig', 'kty' => 'EC', 'kid' => $kid, 'crv' => 'P-256', 'alg' => 'ES256', 'x' => $x, 'y' => $y];
    }

    /** Publieke JWK van een bestaande provisioner-sleutel (of null). */
    public function publicJwkFor(string $kind): ?array
    {
        return is_file($this->keyDir . "/$kind.key") ? self::publicJwk($this->loadKey($kind)) : null;
    }

    private function loadKey(string $kind)
    {
        $pem = @file_get_contents($this->keyDir . "/$kind.key");
        if ($pem === false) {
            throw new \RuntimeException("Provisioner-sleutel '$kind' ontbreekt; is de intermediate geïnstalleerd?");
        }
        return openssl_pkey_get_private($pem);
    }

    /** DER ECDSA-handtekening -> JOSE r||s (64 bytes) */
    private static function derToJose(string $der): string
    {
        $pos = 2;
        if (ord($der[1]) & 0x80) {
            $pos += ord($der[1]) & 0x7f;
        }
        $out = '';
        for ($i = 0; $i < 2; $i++) {
            $pos++; // 0x02
            $len = ord($der[$pos++]);
            $int = substr($der, $pos, $len);
            $pos += $len;
            $out .= str_pad(ltrim($int, "\0"), 32, "\0", STR_PAD_LEFT);
        }
        return $out;
    }

    public function token(string $kind, string $subject, array $sans, string $path, array $extra = []): string
    {
        $key = $this->loadKey($kind);
        $jwk = self::publicJwk($key);
        $now = time();
        $hdr = ['alg' => 'ES256', 'kid' => $jwk['kid'], 'typ' => 'JWT'];
        $claims = $extra + [
            'iss' => match ($kind) { 'tpl' => self::TPL['name'], 'ssh' => self::SSH['name'], default => self::PROVISIONERS[$kind]['name'] },
            'sub' => $subject,
            'aud' => rtrim($this->url, '/') . $path,
            'iat' => $now, 'nbf' => $now - 30, 'exp' => $now + 300,
            'jti' => bin2hex(random_bytes(16)),
        ];
        if ($sans !== []) {
            $claims['sans'] = array_values($sans);
        }
        $input = self::b64u(json_encode($hdr)) . '.' . self::b64u(json_encode($claims, JSON_UNESCAPED_SLASHES));
        if (!openssl_sign($input, $sig, $key, OPENSSL_ALGO_SHA256)) {
            throw new \RuntimeException('JWT ondertekenen mislukt');
        }
        return $input . '.' . self::b64u(self::derToJose($sig));
    }

    private function call(string $path, array $body): array
    {
        $ch = curl_init(rtrim($this->url, '/') . $path);
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => json_encode($body, JSON_UNESCAPED_SLASHES),
            CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CAINFO => $this->rootPemFile,
            CURLOPT_TIMEOUT => 30,
        ]);
        $res = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($res === false) {
            throw new \RuntimeException("CA niet bereikbaar: $err");
        }
        $j = json_decode((string)$res, true) ?? [];
        if ($code >= 400) {
            throw new \RuntimeException('CA weigerde: ' . ($j['message'] ?? $j['detail'] ?? substr((string)$res, 0, 300)));
        }
        return $j;
    }

    /**
     * Teken een CSR. $sans moet exact overeenkomen met de SAN's in de CSR
     * (DNS, IP, e-mail). Geeft ['crt' => PEM, 'chain' => [PEM...]].
     */
    public function sign(string $kind, string $csrPem, string $subject, array $sans, ?int $days = null): array
    {
        $token = $this->token($kind, $subject, $sans, '/1.0/sign');
        $body = ['csr' => $csrPem, 'ott' => $token];
        if ($days) {
            $body['notAfter'] = ($days * 24) . 'h';
        }
        $j = $this->call('/1.0/sign', $body);
        return ['crt' => $j['crt'] ?? '', 'chain' => $j['certChain'] ?? [$j['crt'] ?? '', $j['ca'] ?? '']];
    }

    /**
     * Teken een CSR volgens een certificaattemplate: $cert (onderwerp, keyUsage, extKeyUsage, aia) gaat in het
     * token en het step-ca-template neemt het over.
     */
    public function signTemplate(string $csrPem, string $subject, array $sans, array $cert, int $days): array
    {
        $token = $this->token('tpl', $subject, $sans, '/1.0/sign', ['rzpki' => $cert]);
        $j = $this->call('/1.0/sign', ['csr' => $csrPem, 'ott' => $token, 'notAfter' => ($days * 24) . 'h']);
        return ['crt' => $j['crt'] ?? '', 'chain' => $j['certChain'] ?? [$j['crt'] ?? '', $j['ca'] ?? '']];
    }

    /**
     * SSH-certificaat laten tekenen. $pubWire = de base64 uit een authorized_keys-regel; $valid = duur ("16h").
     * Geeft de base64 van het certificaat (zonder type ervoor).
     */
    public function signSsh(string $pubWire, string $certType, string $keyId, array $principals, string $valid): string
    {
        $ssh = ['certType' => $certType, 'keyID' => $keyId, 'principals' => array_values($principals), 'validAfter' => '', 'validBefore' => $valid];
        $token = $this->token('ssh', $keyId, [], '/1.0/ssh/sign', ['step' => ['ssh' => $ssh]]);
        $j = $this->call('/1.0/ssh/sign', ['publicKey' => $pubWire, 'ott' => $token] + $ssh);
        return (string)($j['crt'] ?? throw new \RuntimeException('Geen SSH-certificaat ontvangen'));
    }

    /** Publieke SSH-CA-sleutels van step-ca (authorized_keys-formaat). */
    public function sshRoots(): array
    {
        $ch = curl_init(rtrim($this->url, '/') . '/1.0/ssh/roots');
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CAINFO => $this->rootPemFile, CURLOPT_TIMEOUT => 15]);
        $res = curl_exec($ch);
        curl_close($ch);
        $j = json_decode((string)$res, true) ?: [];
        return ['user' => self::authorizedKey((string)($j['userKey'][0] ?? '')),
            'host' => self::authorizedKey((string)($j['hostKey'][0] ?? ''))];
    }

    /** step-ca geeft alleen base64 (wire-formaat); maak er een authorized_keys-regel van ("type base64"). */
    public static function authorizedKey(string $k): string
    {
        $k = trim($k);
        if ($k === '' || str_contains($k, ' ')) return $k;
        $w = base64_decode($k, true);
        if ($w === false || strlen($w) < 4) return '';
        $n = unpack('N', substr($w, 0, 4))[1];
        $type = substr($w, 4, $n);
        return preg_match('/^[a-z0-9@.-]+$/', $type) ? "$type $k" : '';
    }

    /** Passieve intrekking. $serialDec = decimaal serienummer (zoals step-ca het opslaat). */
    public function revoke(string $serialDec, int $reasonCode, string $reason): void
    {
        $token = $this->token('web', $serialDec, [], '/1.0/revoke');
        $this->call('/1.0/revoke', ['serial' => $serialDec, 'ott' => $token, 'reasonCode' => $reasonCode,
            'reason' => $reason, 'passive' => true]);
    }

    // ------------------------------------------------------------ configuratie
    /** Templates voor de provisioners. */
    public static function templates(string $org, string $crlUrl): array
    {
        $ku = '{{- if typeIs "*rsa.PublicKey" .Insecure.CR.PublicKey }}["keyEncipherment", "digitalSignature"]{{- else }}["digitalSignature"]{{- end }}';
        $orgJ = json_encode($org);
        $crl = json_encode([$crlUrl]);
        // ACME: SAN's = de gevalideerde identifiers. JWK (portal/CLI): SAN's letterlijk uit de CSR. Zonder SAN's
        // in de CSR vult step-ca anders de CN in als DNS-naam (bijv. "DNS:Jan Laptop" of "DNS:Rehman Code Signing").
        $csrSans = '"dnsNames": {{ toJson .Insecure.CR.DNSNames }}, "ipAddresses": {{ toJson .Insecure.CR.IPAddresses }}, '
            . '"emailAddresses": {{ toJson .Insecure.CR.EmailAddresses }}';
        $tls = fn(string $eku, string $sans) => <<<TPL
{
  "subject": {"commonName": {{ toJson .Subject.CommonName }}, "organization": $orgJ},
  $sans,
  "keyUsage": $ku,
  "extKeyUsage": $eku,
  "basicConstraints": {"isCA": false},
  "crlDistributionPoints": $crl
}
TPL;
        // Templates: SAN's uit de CSR (step-ca controleert ze tegen het token), isCA vast uit, CRL altijd;
        // onderwerp, (extended) key usage en AIA komen van het portal (gecontroleerd tegen het template).
        $tpl = <<<TPL
{{- \$c := .Token.rzpki }}
{
  "subject": {{ toJson \$c.subject }},
  $csrSans,
  "keyUsage": {{ toJson \$c.keyUsage }},
  "extKeyUsage": {{ toJson \$c.extKeyUsage }},
  "basicConstraints": {"isCA": false},
  "crlDistributionPoints": $crl{{ if \$c.aia }},
  "issuingCertificateURL": {{ toJson \$c.aia }}{{ end }}
}
TPL;
        return [
            'tpl.tpl'    => $tpl,
            'web.tpl'    => $tls('["serverAuth", "clientAuth"]', $csrSans),
            'acme.tpl'   => $tls('["serverAuth", "clientAuth"]', '"sans": {{ toJson .SANs }}'),
            'client.tpl' => $tls('["clientAuth"]', $csrSans),
            'code.tpl'   => <<<TPL
{
  "subject": {"commonName": {{ toJson .Insecure.CR.Subject.CommonName }}, "organization": $orgJ},
  "emailAddresses": {{ toJson .Insecure.CR.EmailAddresses }},
  "keyUsage": ["digitalSignature"],
  "extKeyUsage": ["codeSigning"],
  "basicConstraints": {"isCA": false},
  "crlDistributionPoints": $crl
}
TPL,
        ];
    }

    /**
     * Volledige ca.json. Het DB-wachtwoord vult de agent in (placeholder).
     * $jwks = ['web' => jwk, 'client' => jwk, 'code' => jwk]
     * $slug: '' voor de standaard-intermediate, anders een extra intermediate (eigen container en database).
     */
    public static function caJson(array $s, array $jwks, string $slug = ''): array
    {
        $name = $slug === '' ? 'rzpki-ca' : "rzpki-ca-$slug";
        $dur = fn(int $days) => ($days * 24) . 'h';
        $claims = fn(int $days) => [
            'minTLSCertDuration' => '5m', 'maxTLSCertDuration' => $dur($days), 'defaultTLSCertDuration' => $dur($days),
        ];
        $prov = [[
            'type' => 'ACME', 'name' => 'acme',
            'challenges' => ['http-01', 'dns-01', 'tls-alpn-01'],
            'claims' => $claims((int)$s['acme_days']),
            'options' => ['x509' => ['templateFile' => '/home/step/templates/acme.tpl']],
        ]];
        $days = ['web' => (int)$s['web_days'], 'client' => (int)$s['client_days'], 'code' => (int)$s['code_days']];
        foreach (self::PROVISIONERS as $kind => $p) {
            $prov[] = [
                'type' => 'JWK', 'name' => $p['name'], 'key' => $jwks[$kind],
                'claims' => $claims($days[$kind]) + ['disableRenewal' => false],
                'options' => ['x509' => ['templateFile' => '/home/step/templates/' . $p['tpl']]],
            ];
        }
        if (isset($jwks['tpl'])) {
            // Geldigheid per template; het portal bewaakt het maximum (nooit langer dan de intermediate).
            $prov[] = [
                'type' => 'JWK', 'name' => self::TPL['name'], 'key' => $jwks['tpl'],
                'claims' => ['minTLSCertDuration' => '1h', 'maxTLSCertDuration' => $dur(max(1, (int)$s['ica_days'])),
                    'defaultTLSCertDuration' => $dur(min(365, max(1, (int)$s['ica_days']))), 'disableRenewal' => false],
                'options' => ['x509' => ['templateFile' => '/home/step/templates/' . self::TPL['tpl']]],
            ];
        }
        if (isset($jwks['ssh']) && ($s['ssh_enabled'] ?? '0') === '1') {
            $h = fn(int $hours) => max(1, $hours) . 'h';
            $prov[] = [
                'type' => 'JWK', 'name' => self::SSH['name'], 'key' => $jwks['ssh'],
                'claims' => ['enableSSHCA' => true,
                    'minUserSSHCertDuration' => '5m', 'maxUserSSHCertDuration' => $h((int)($s['ssh_user_max_hours'] ?? 168)),
                    'defaultUserSSHCertDuration' => $h((int)($s['ssh_user_hours'] ?? 16)),
                    'minHostSSHCertDuration' => '5m', 'maxHostSSHCertDuration' => $h(24 * (int)($s['ssh_host_max_days'] ?? 1825)),
                    'defaultHostSSHCertDuration' => $h(24 * (int)($s['ssh_host_days'] ?? 365))],
            ];
        }
        $cfg = [
            'root' => '/home/step/certs/root_ca.crt',
            'crt' => '/home/step/certs/intermediate_ca.crt',
            'key' => '/home/step/secrets/intermediate_ca_key',
            'address' => ':9000',
            'insecureAddress' => '',
            'dnsNames' => array_values(array_unique([$s['fqdn'], $name, 'localhost'])),
            'logger' => ['format' => 'text'],
            'db' => ['type' => 'mysql', 'dataSource' => 'stepca:${STEPCA_DB_PASSWORD}@tcp(rzpki-db:3306)/',
                     'database' => $slug === '' ? 'stepca' : "stepca_$slug"],
            'crl' => ['enabled' => true, 'generateOnRevoke' => true, 'cacheDuration' => '24h0m0s',
                      'renewPeriod' => '16h0m0s'],
            'authority' => ['provisioners' => $prov, 'backdate' => '1m0s'],
            'tls' => ['cipherSuites' => ['TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
                'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
                'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256'],
                'minVersion' => 1.2, 'maxVersion' => 1.3, 'renegotiation' => false],
        ];
        if (isset($jwks['ssh']) && ($s['ssh_enabled'] ?? '0') === '1') {
            $cfg['ssh'] = ['hostKey' => '/home/step/secrets/ssh_host_ca_key', 'userKey' => '/home/step/secrets/ssh_user_ca_key'];
        }
        return $cfg;
    }
}
