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
    ];

    public static function configured(): bool
    {
        return App::setting('smtp_host') !== '' && App::setting('smtp_from') !== '';
    }

    /** Stuurt een melding als die soort aan staat. Fouten komen in de auditlog, nooit bij de gebruiker. */
    public static function notify(string $kind, array $to, string $subject, string $body): void
    {
        if (!self::configured() || App::setting($kind) !== '1') {
            return;
        }
        $to = array_values(array_unique(array_filter($to, fn($a) => filter_var($a, FILTER_VALIDATE_EMAIL))));
        if (!$to) {
            return;
        }
        try {
            self::send($to, $subject, $body);
        } catch (\Throwable $e) {
            App::audit('mail_failed', $subject . ': ' . $e->getMessage(), 'system');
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

    /** @param string[] $to */
    public static function send(array $to, string $subject, string $body, ?array $cfg = null): void
    {
        $c = $cfg ?? [
            'host' => App::setting('smtp_host'), 'port' => (int)App::setting('smtp_port'),
            'security' => App::setting('smtp_security'), 'user' => App::setting('smtp_user'),
            'pass' => App::unseal(App::setting('smtp_pass')), 'from' => App::setting('smtp_from'),
            'from_name' => App::setting('smtp_from_name'), 'verify' => App::setting('smtp_verify') === '1',
        ];
        if ($c['host'] === '' || !filter_var($c['from'], FILTER_VALIDATE_EMAIL)) {
            throw new \RuntimeException('SMTP is niet (volledig) ingesteld');
        }
        $port = $c['port'] ?: ($c['security'] === 'tls' ? 465 : ($c['security'] === 'starttls' ? 587 : 25));
        $ctx = stream_context_create(['ssl' => self::sslOpts($c['verify'], $c['host'])]);
        $remote = ($c['security'] === 'tls' ? 'tls://' : 'tcp://') . $c['host'] . ':' . $port;
        $s = @stream_socket_client($remote, $errno, $errstr, 10, STREAM_CLIENT_CONNECT, $ctx);
        if (!$s) {
            throw new \RuntimeException("Geen verbinding met $c[host]:$port ($errstr)");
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
                if (!@stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT)) {
                    throw new \RuntimeException('TLS-handshake mislukt (klopt het certificaat van de mailserver?)');
                }
                $caps = self::cmd($s, $ehlo, 250);
            }
            if ($c['user'] !== '') {
                if (preg_match('/AUTH[ =][^\r\n]*PLAIN/i', $caps)) {
                    self::cmd($s, 'AUTH PLAIN ' . base64_encode("\0" . $c['user'] . "\0" . $c['pass']), 235, true);
                } else {
                    self::cmd($s, 'AUTH LOGIN', 334);
                    self::cmd($s, base64_encode($c['user']), 334, true);
                    self::cmd($s, base64_encode($c['pass']), 235, true);
                }
            }
            self::cmd($s, 'MAIL FROM:<' . $c['from'] . '>', 250);
            foreach ($to as $r) {
                self::cmd($s, 'RCPT TO:<' . $r . '>', 250);
            }
            self::cmd($s, 'DATA', 354);
            $msg = self::message($c, $to, $subject, $body);
            fwrite($s, $msg . "\r\n.\r\n");
            self::expect($s, 250);
            self::cmd($s, 'QUIT', 221);
        } finally {
            fclose($s);
        }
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
        if ($all === '') {
            throw new \RuntimeException('geen antwoord van de mailserver (time-out)');
        }
        if ((int)substr($all, 0, 3) !== $code) {
            throw new \RuntimeException(trim(substr($all, 0, 300)));
        }
        return $all;
    }
}
