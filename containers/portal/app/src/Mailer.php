<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Kleine SMTP-client (geen extensies nodig): STARTTLS of directe TLS, AUTH PLAIN/LOGIN.
 * Certificaten van de mailserver worden gecontroleerd tegen de systeem-CA's én de eigen root,
 * zodat een mailserver met een Rz//PKI-certificaat ook werkt.
 */
final class Mailer
{
    public const SECURITY = ['starttls' => 'STARTTLS (meestal poort 587)', 'tls' => 'TLS/SSL (meestal poort 465)', 'none' => 'Geen (alleen intern, poort 25)'];

    /** Soorten meldingen en hun instelling. */
    public const NOTIFY = [
        'notify_access' => 'Toegangsverzoeken voor templates (naar beheerders) en het besluit (naar de aanvrager)',
        'notify_requests' => 'Nieuwe certificaataanvragen die goedgekeurd moeten worden (naar goedkeurders)',
        'notify_decisions' => 'Aanvraag goedgekeurd of afgewezen (naar de aanvrager)',
        'notify_system' => 'Updates en backups: beschikbaar, gelukt of mislukt (naar beheerders)',
        'notify_expiry' => 'Certificaten die bijna verlopen, 30/14/7/1 dagen vooraf (naar de aanvrager en beheerders); ook de root-CRL en de CA\'s zelf',
        'notify_network' => 'Problemen gevonden bij de netwerkscan, alleen als er iets veranderd is (naar beheerders)',
        'notify_weekly' => 'Weekoverzicht op maandagochtend (naar beheerders)',
    ];

    /** Verloop van de laatste send(): regels "> ..." (wij), "< ..." (server) en "* ..." (info). Inloggegevens worden gemaskeerd. */
    public static array $log = [];

    public static function configured(): bool
    {
        return App::setting('smtp_host') !== '' && App::setting('smtp_from') !== '';
    }

    /** Stuurt een melding als die soort aan staat. Fouten komen in de auditlog, nooit bij de gebruiker. */
    public static function notify(string $kind, array $to, string $subject, string $body): void
    {
        Pushover::notify($kind, $subject, $body);
        if (!self::configured() || App::setting($kind) !== '1') {
            return;
        }
        $to = array_values(array_unique(array_filter($to, fn($a) => filter_var($a, FILTER_VALIDATE_EMAIL))));
        if (!$to) {
            return;
        }
        try {
            $reply = self::send($to, $subject, $body);
            App::audit('mail_sent', $subject . ' → ' . implode(', ', $to) . ($reply !== '' ? ' (' . $reply . ')' : ''), 'system');
        } catch (\Throwable $e) {
            App::audit('mail_failed', $subject . ' → ' . implode(', ', $to) . ': ' . $e->getMessage(), 'system');
        }
    }

    /** E-mailadressen van actieve gebruikers met een van deze rollen (admin altijd mee). */
    public static function roleMails(string ...$roles): array
    {
        $roles[] = 'admin';
        $in = implode(',', array_fill(0, count($roles), '?'));
        $st = App::$db->prepare("SELECT email FROM users WHERE active = 1 AND email <> '' AND role IN ($in)");
        $st->execute($roles);
        return $st->fetchAll(\PDO::FETCH_COLUMN);
    }

    public static function userMail(string $username): array
    {
        $u = App::getUser($username);
        return $u && $u['active'] && $u['email'] ? [$u['email']] : [];
    }

    public static function link(string $path): string
    {
        return 'https://' . App::setting('fqdn') . $path;
    }

    /** Huidige mailinstellingen als config voor send(). */
    public static function config(): array
    {
        return [
            'host' => App::setting('smtp_host'), 'port' => (int)App::setting('smtp_port'),
            'security' => App::setting('smtp_security'), 'user' => App::setting('smtp_user'),
            'pass' => App::unseal(App::setting('smtp_pass')), 'from' => App::setting('smtp_from'),
            'from_name' => App::setting('smtp_from_name'), 'verify' => App::setting('smtp_verify') === '1',
        ];
    }

    /** Standaardpoort bij een beveiliging. */
    public static function defaultPort(string $security): int
    {
        return $security === 'tls' ? 465 : ($security === 'starttls' ? 587 : 25);
    }

    /** Waarschuwing als poort en beveiliging niet bij elkaar lijken te passen ('' = in orde). */
    public static function portWarning(string $security, int $port): string
    {
        if ($security === 'tls' && in_array($port, [25, 587], true)) {
            return "Poort $port gebruikt normaal STARTTLS, niet TLS/SSL. Kies STARTTLS, of poort 465 bij TLS/SSL.";
        }
        if ($security === 'starttls' && $port === 465) {
            return 'Poort 465 gebruikt normaal TLS/SSL (direct versleuteld), niet STARTTLS. Kies TLS/SSL, of poort 587 bij STARTTLS.';
        }
        if ($security === 'none' && in_array($port, [465, 587], true)) {
            return "Poort $port vraagt normaal om versleuteling; zonder beveiliging weigert de server vaak het inloggen.";
        }
        return '';
    }

    /**
     * Verstuurt de mail. Geeft het laatste antwoord van de server terug (bijv. "250 2.0.0 Ok: queued as ABC123").
     * Het hele gesprek met de server staat daarna in Mailer::$log.
     * @param string[] $to
     */
    public static function send(array $to, string $subject, string $body, ?array $cfg = null): string
    {
        self::$log = [];
        $c = $cfg ?? self::config();
        if ($c['host'] === '' || !filter_var($c['from'], FILTER_VALIDATE_EMAIL)) {
            throw new \RuntimeException('SMTP is niet (volledig) ingesteld');
        }
        $port = $c['port'] ?: self::defaultPort($c['security']);
        $ctx = stream_context_create(['ssl' => self::sslOpts($c['verify'], $c['host']) + ['capture_peer_cert' => true]]);
        $remote = ($c['security'] === 'tls' ? 'tls://' : 'tcp://') . $c['host'] . ':' . $port;
        self::$log[] = '* Verbinden met ' . $c['host'] . ':' . $port . ' (' . ($c['security'] === 'tls' ? 'direct TLS' : ($c['security'] === 'starttls' ? 'daarna STARTTLS' : 'onversleuteld'))
            . ', certificaatcontrole ' . ($c['verify'] ? 'aan' : 'uit') . ')';
        $warn = [];
        set_error_handler(function ($no, $msg) use (&$warn) { $warn[] = $msg; return true; });
        try {
            $s = stream_socket_client($remote, $errno, $errstr, 10, STREAM_CLIENT_CONNECT, $ctx);
        } finally {
            restore_error_handler();
        }
        if (!$s) {
            $why = self::cleanErr(array_merge($warn, [$errstr]));
            self::$log[] = '* Mislukt: ' . ($why ?: 'onbekende fout');
            throw new \RuntimeException("Geen verbinding met $c[host]:$port" . ($why !== '' ? " ($why)" : ''));
        }
        self::$log[] = '* Verbonden met ' . (stream_socket_get_name($s, true) ?: $c['host']);
        if ($c['security'] === 'tls') {
            self::logTls($s, $ctx);
        }
        stream_set_timeout($s, 15);
        try {
            self::expect($s, 220);
            $ehlo = 'EHLO ' . (App::setting('fqdn') ?: 'rzpki');
            $caps = self::cmd($s, $ehlo, 250);
            if ($c['security'] === 'starttls') {
                if (stripos($caps, 'STARTTLS') === false) {
                    throw new \RuntimeException('De mailserver biedt geen STARTTLS aan');
                }
                self::cmd($s, 'STARTTLS', 220);
                $warn = [];
                set_error_handler(function ($no, $msg) use (&$warn) { $warn[] = $msg; return true; });
                try {
                    $ok = stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT);
                } finally {
                    restore_error_handler();
                }
                if (!$ok) {
                    $why = self::cleanErr($warn);
                    self::$log[] = '* TLS-handshake mislukt' . ($why !== '' ? ': ' . $why : '');
                    throw new \RuntimeException('TLS-handshake mislukt' . ($why !== '' ? " ($why)" : ' (klopt het certificaat van de mailserver?)'));
                }
                self::logTls($s, $ctx);
                $caps = self::cmd($s, $ehlo, 250);
            }
            if ($c['user'] !== '') {
                if (preg_match('/AUTH[ =][^\r\n]*PLAIN/i', $caps)) {
                    self::cmd($s, 'AUTH PLAIN ' . base64_encode("\0" . $c['user'] . "\0" . $c['pass']), 235, true);
                } elseif (preg_match('/AUTH[ =][^\r\n]*LOGIN/i', $caps)) {
                    self::cmd($s, 'AUTH LOGIN', 334);
                    self::cmd($s, base64_encode($c['user']), 334, true);
                    self::cmd($s, base64_encode($c['pass']), 235, true);
                } else {
                    throw new \RuntimeException('De mailserver biedt hier geen inloggen aan (AUTH PLAIN/LOGIN)'
                        . ($c['security'] === 'none' ? '; veel servers staan dat alleen toe over een versleutelde verbinding' : ''));
                }
            }
            self::cmd($s, 'MAIL FROM:<' . $c['from'] . '>', 250);
            foreach ($to as $r) {
                self::cmd($s, 'RCPT TO:<' . $r . '>', 250);
            }
            self::cmd($s, 'DATA', 354);
            $msg = self::message($c, $to, $subject, $body);
            fwrite($s, $msg . "\r\n.\r\n");
            self::$log[] = '> (bericht: ' . strlen($msg) . ' bytes)';
            try {
                $reply = trim(self::expect($s, 250));
            } catch (\RuntimeException $e) {
                throw new \RuntimeException('Bericht geweigerd: ' . $e->getMessage());
            }
            try {
                self::cmd($s, 'QUIT', 221);
            } catch (\RuntimeException) {
                // bericht is al aangenomen; een slordige QUIT maakt niet uit
            }
            return preg_replace('/\s+/', ' ', $reply);
        } finally {
            fclose($s);
        }
    }

    /** PHP/OpenSSL-waarschuwingen terugbrengen tot de kern, zonder dubbelingen. */
    private static function cleanErr(array $msgs): string
    {
        $out = [];
        foreach ($msgs as $m) {
            $m = preg_replace(['/^stream_socket_\w+\(\): /', '/Unable to connect to \S+ \((.*)\)$/', '/^php_network_getaddresses: /', '/SSL operation failed with code \d+\. OpenSSL Error messages:\s*/',
                '/error:[0-9A-F]+:[A-Za-z ]+routines?:[^:]*:/', '/^Failed to enable crypto$/'], ['', '$1', '', '', '', ''], trim((string)$m));
            foreach (preg_split('/\n+/', $m) as $part) {
                $part = trim($part);
                if ($part !== '' && $part !== 'Unknown error' && !in_array($part, $out, true)) {
                    $out[] = $part;
                }
            }
        }
        return implode('; ', $out);
    }

    /** @param resource $s @param resource $ctx */
    private static function logTls($s, $ctx): void
    {
        $m = stream_get_meta_data($s)['crypto'] ?? [];
        $line = '* TLS: ' . ($m['protocol'] ?? '?') . ', ' . ($m['cipher_name'] ?? '?');
        $cert = stream_context_get_options($ctx)['ssl']['peer_certificate'] ?? null;
        if ($cert && ($p = openssl_x509_parse($cert))) {
            $line .= ' · certificaat ' . ($p['subject']['CN'] ?? '?') . ', uitgegeven door ' . ($p['issuer']['CN'] ?? ($p['issuer']['O'] ?? '?'))
                . ', geldig tot ' . date('Y-m-d', $p['validTo_time_t']);
        }
        self::$log[] = $line;
    }

    /** Uitleg in gewone taal bij een foutmelding van send(), op basis van de instellingen ('' = geen idee). */
    public static function hint(string $err, array $c): string
    {
        $port = (int)$c['port'] ?: self::defaultPort($c['security']);
        $e = strtolower($err);
        $h = [];
        if ($w = self::portWarning($c['security'], $port)) {
            $h[] = $w;
        }
        if (str_contains($e, 'wrong version number') || str_contains($e, 'unknown protocol') || str_contains($e, 'packet length too long')) {
            $h[] = 'De server praat hier geen direct TLS: kies STARTTLS (poort 587) of zet de poort op 465.';
        } elseif (str_contains($e, 'time-out') && $c['security'] === 'starttls') {
            $h[] = 'De server zegt niets: op deze poort verwacht hij waarschijnlijk direct TLS. Kies TLS/SSL (poort 465).';
        }
        if (str_contains($e, 'certificate verify failed') || str_contains($e, 'peer certificate cn') || str_contains($e, 'did not match expected')) {
            $h[] = 'Het certificaat van de mailserver wordt niet vertrouwd of past niet bij de naam ' . $c['host']
                . '. Gebruik de naam die in het certificaat staat, geef de mailserver een certificaat van deze PKI, of zet de certificaatcontrole uit (minder veilig).';
        }
        if (str_contains($e, 'connection refused')) {
            $h[] = 'De server weigert de verbinding: klopt de poort, en draait de mailserver?';
        } elseif (str_contains($e, 'timed out') || str_contains($e, 'no route') || str_contains($e, 'network is unreachable')) {
            $h[] = 'Geen antwoord: staat er een firewall tussen, of blokkeert de provider deze poort?';
        } elseif (str_contains($e, 'getaddrinfo') || str_contains($e, 'name or service not known') || str_contains($e, 'name resolution')) {
            $h[] = 'De naam ' . $c['host'] . ' is niet te vinden in DNS (vanuit de portal-container).';
        }
        if (str_starts_with($err, 'Inloggen') || preg_match('/\b(535|534|530)\b/', $err)) {
            $h[] = 'Gebruikersnaam of wachtwoord klopt niet, of de server wil een app-wachtwoord. Bij Microsoft 365 moet "Authenticated SMTP" aan staan voor dit account.';
        }
        if (preg_match('/^MAIL: .*\b(550|553|554|530)\b/', $err)) {
            $h[] = 'De server accepteert dit afzenderadres niet. Vaak moet de afzender gelijk zijn aan de gebruikersnaam of een alias ervan ("Send As").';
        }
        if (preg_match('/^RCPT: .*\b(550|551|553|554)\b/', $err)) {
            $h[] = 'De ontvanger wordt geweigerd (bestaat niet, of de server staat doorsturen naar buiten niet toe zonder inloggen).';
        }
        if (str_starts_with($err, 'Bericht geweigerd')) {
            $h[] = 'De server heeft het bericht na ontvangst geweigerd (spamfilter, SPF/DKIM of een te strikte afzenderregel).';
        }
        return implode(' ', array_unique($h));
    }

    private static function sslOpts(bool $verify, string $host): array
    {
        if (!$verify) {
            return ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true];
        }
        $o = ['verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => $host];
        $root = Pki::publicFile('root.crt.pem');
        $sys = @file_get_contents('/etc/ssl/certs/ca-certificates.crt') ?: '';
        if ($root) {
            $f = App::$data . '/cache/mail-ca.pem';
            $bundle = $sys . "\n" . $root;
            if (@file_get_contents($f) !== $bundle) {
                file_put_contents($f, $bundle);
            }
            $o['cafile'] = $f;
        }
        return $o;
    }

    private static function message(array $c, array $to, string $subject, string $body): string
    {
        $name = $c['from_name'] !== '' ? $c['from_name'] : Brand::NAME;
        $h = [
            'Date: ' . date('r'),
            'From: ' . self::encode($name) . ' <' . $c['from'] . '>',
            'To: ' . implode(', ', $to),
            'Subject: ' . self::encode($subject),
            'Message-ID: <' . bin2hex(random_bytes(12)) . '@' . (App::setting('fqdn') ?: 'rzpki') . '>',
            'MIME-Version: 1.0',
            'Content-Type: text/plain; charset=UTF-8',
            'Content-Transfer-Encoding: base64',
            'Auto-Submitted: auto-generated',
        ];
        $text = $body . "\n\n-- \n" . Brand::NAME . ' · ' . self::link('/') . "\n";
        $text = str_replace(["\r\n", "\r"], "\n", $text);
        return implode("\r\n", $h) . "\r\n\r\n" . rtrim(chunk_split(base64_encode(str_replace("\n", "\r\n", $text)), 76, "\r\n"));
    }

    private static function encode(string $s): string
    {
        $s = str_replace(["\r", "\n"], ' ', $s);
        return preg_match('/[^\x20-\x7e]/', $s) ? '=?UTF-8?B?' . base64_encode($s) . '?=' : $s;
    }

    /** @param resource $s */
    private static function cmd($s, string $line, int $code, bool $secret = false): string
    {
        if (preg_match('/[\r\n]/', $line)) {
            throw new \RuntimeException('Ongeldige invoer voor de mailserver');
        }
        fwrite($s, $line . "\r\n");
        self::$log[] = '> ' . ($secret ? (str_starts_with($line, 'AUTH PLAIN') ? 'AUTH PLAIN ••••••••' : '••••••••') : $line);
        try {
            return self::expect($s, $code);
        } catch (\RuntimeException $e) {
            throw new \RuntimeException(($secret ? 'Inloggen bij de mailserver mislukt: ' : explode(' ', $line)[0] . ': ') . $e->getMessage());
        }
    }

    /** @param resource $s */
    private static function expect($s, int $code): string
    {
        $all = '';
        while (($l = fgets($s, 1024)) !== false) {
            $all .= $l;
            if (strlen($l) < 4 || $l[3] !== '-') {
                break;
            }
        }
        foreach (preg_split('/\r?\n/', rtrim($all)) as $l) {
            if ($l !== '') {
                self::$log[] = '< ' . substr($l, 0, 300);
            }
        }
        if ($all === '') {
            self::$log[] = '* Geen antwoord binnen 15 seconden';
            throw new \RuntimeException('geen antwoord van de mailserver (time-out)');
        }
        if ((int)substr($all, 0, 3) !== $code) {
            throw new \RuntimeException(trim(substr($all, 0, 300)));
        }
        return $all;
    }
}
