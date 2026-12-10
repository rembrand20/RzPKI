<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Tweestapsverificatie: authenticator-app (TOTP, RFC 6238), herstelcodes en passkeys (WebAuthn).
 * Geen externe bibliotheken: CBOR/COSE en de handtekeningcontrole staan hieronder.
 */
final class Mfa
{
    public const ISSUER = 'Rz//PKI';
    private const CHALLENGE_TTL = 300;

    // ------------------------------------------------------------ status & beleid
    /** @return array{totp: bool, passkeys: int, codes: int} */
    public static function status(string $user): array
    {
        $u = App::getUser($user);
        $st = App::$db->prepare('SELECT COUNT(*) FROM passkeys WHERE username = ?');
        $st->execute([$user]);
        $pk = (int)$st->fetchColumn();
        $st = App::$db->prepare('SELECT COUNT(*) FROM recovery_codes WHERE username = ? AND used_at IS NULL');
        $st->execute([$user]);
        return ['totp' => !empty($u['totp_secret']), 'passkeys' => $pk, 'codes' => (int)$st->fetchColumn()];
    }

    public static function enabled(string $user): bool
    {
        $s = self::status($user);
        return $s['totp'] || $s['passkeys'] > 0;
    }

    public static function required(array $u): bool
    {
        return App::setting('mfa_all') === '1' || ($u['role'] === 'admin' && App::setting('mfa_admins') === '1');
    }

    /** Wist alle tweede factoren van een gebruiker (beheerder: telefoon kwijt). */
    public static function reset(string $user): void
    {
        App::$db->prepare('UPDATE users SET totp_secret = NULL, totp_last = NULL WHERE username = ?')->execute([$user]);
        App::$db->prepare('DELETE FROM passkeys WHERE username = ?')->execute([$user]);
        App::$db->prepare('DELETE FROM recovery_codes WHERE username = ?')->execute([$user]);
    }

    // ------------------------------------------------------------ geheim versleutelen (sleutel in de datamap)
    private static function key(): string
    {
        $f = App::$data . '/mfa.key';
        if (!is_file($f)) {
            $old = umask(0077);
            file_put_contents($f, random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES), LOCK_EX);
            umask($old);
        }
        $k = (string)file_get_contents($f);
        if (strlen($k) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new \RuntimeException('mfa.key is beschadigd');
        }
        return $k;
    }

    private static function seal(string $plain): string
    {
        $n = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        return 'v1:' . base64_encode($n . sodium_crypto_secretbox($plain, $n, self::key()));
    }

    private static function open(string $sealed): ?string
    {
        $raw = base64_decode(substr($sealed, 3), true);
        if (!str_starts_with($sealed, 'v1:') || $raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            return null;
        }
        $p = sodium_crypto_secretbox_open(substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), self::key());
        return $p === false ? null : $p;
    }

    // ------------------------------------------------------------ TOTP
    public static function newTotpSecret(): string
    {
        return self::base32(random_bytes(20));
    }

    public static function totpUri(string $user, string $secret): string
    {
        $label = rawurlencode(self::ISSUER) . ':' . rawurlencode($user);
        return "otpauth://totp/$label?secret=$secret&issuer=" . rawurlencode(self::ISSUER) . '&algorithm=SHA1&digits=6&period=30';
    }

    /** Geeft de gebruikte tijdstap terug bij een geldige code (±30 s speling), anders null. */
    public static function totpStep(string $secret, string $code, int $after = 0, ?int $now = null): ?int
    {
        $code = preg_replace('/\s+/', '', $code);
        if (!preg_match('/^\d{6}$/', $code)) {
            return null;
        }
        $key = self::base32Decode($secret);
        $t = intdiv($now ?? time(), 30);
        foreach ([0, -1, 1] as $off) {
            $step = $t + $off;
            if ($step > $after && hash_equals(self::hotp($key, $step), $code)) {
                return $step;
            }
        }
        return null;
    }

    public static function hotp(string $key, int $counter): string
    {
        $h = hash_hmac('sha1', pack('J', $counter), $key, true);
        $o = ord($h[19]) & 0x0f;
        $v = ((ord($h[$o]) & 0x7f) << 24) | (ord($h[$o + 1]) << 16) | (ord($h[$o + 2]) << 8) | ord($h[$o + 3]);
        return str_pad((string)($v % 1000000), 6, '0', STR_PAD_LEFT);
    }

    public static function enableTotp(string $user, string $secret, int $step): void
    {
        App::$db->prepare('UPDATE users SET totp_secret = ?, totp_last = ? WHERE username = ?')
            ->execute([self::seal($secret), $step, $user]);
    }

    public static function disableTotp(string $user): void
    {
        App::$db->prepare('UPDATE users SET totp_secret = NULL, totp_last = NULL WHERE username = ?')->execute([$user]);
    }

    /** Controleert een code van de app; een code werkt maar één keer. */
    public static function checkTotp(string $user, string $code): bool
    {
        $u = App::getUser($user);
        if (empty($u['totp_secret']) || ($secret = self::open($u['totp_secret'])) === null) {
            return false;
        }
        $step = self::totpStep($secret, $code, (int)$u['totp_last']);
        if ($step === null) {
            return false;
        }
        // atomair: twee gelijktijdige pogingen met dezelfde code kunnen niet allebei slagen
        $st = App::$db->prepare('UPDATE users SET totp_last = ? WHERE username = ? AND (totp_last IS NULL OR totp_last < ?)');
        $st->execute([$step, $user, $step]);
        return $st->rowCount() === 1;
    }

    // ------------------------------------------------------------ herstelcodes
    /** @return string[] 10 nieuwe codes (de oude vervallen) */
    public static function newRecoveryCodes(string $user): array
    {
        App::$db->prepare('DELETE FROM recovery_codes WHERE username = ?')->execute([$user]);
        $ins = App::$db->prepare('INSERT INTO recovery_codes(username, code_hash, created_at) VALUES(?,?,?)');
        $alpha = 'abcdefghjkmnpqrstuvwxyz23456789';
        $codes = [];
        for ($i = 0; $i < 10; $i++) {
            $c = '';
            for ($j = 0; $j < 10; $j++) {
                $c .= $alpha[random_int(0, strlen($alpha) - 1)];
            }
            $c = substr($c, 0, 5) . '-' . substr($c, 5);
            $codes[] = $c;
            $ins->execute([$user, hash('sha256', $c), time()]);
        }
        return $codes;
    }

    public static function useRecoveryCode(string $user, string $code): bool
    {
        $c = strtolower(preg_replace('/[^A-Za-z0-9]/', '', $code));
        if (strlen($c) !== 10) {
            return false;
        }
        $c = substr($c, 0, 5) . '-' . substr($c, 5);
        $st = App::$db->prepare('UPDATE recovery_codes SET used_at = ? WHERE username = ? AND code_hash = ? AND used_at IS NULL');
        $st->execute([time(), $user, hash('sha256', $c)]);
        return $st->rowCount() === 1;
    }

    // ------------------------------------------------------------ passkeys (WebAuthn)
    public static function rpId(): string
    {
        return App::setting('fqdn');
    }

    /** Passkeys werken alleen via https op de ingestelde naam (of localhost bij testen). */
    public static function passkeysUsable(): bool
    {
        $host = strtolower(preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? ''));
        return $host === self::rpId() && (!empty($_SERVER['HTTPS']) || $host === 'localhost');
    }

    /** @return array<string, mixed> */
    public static function passkeys(string $user): array
    {
        $st = App::$db->prepare('SELECT id, name, created_at, last_used FROM passkeys WHERE username = ? ORDER BY id');
        $st->execute([$user]);
        return $st->fetchAll();
    }

    public static function deletePasskey(string $user, int $id): bool
    {
        $st = App::$db->prepare('DELETE FROM passkeys WHERE id = ? AND username = ?');
        $st->execute([$id, $user]);
        return $st->rowCount() === 1;
    }

    private static function challenge(string $purpose): string
    {
        $c = self::b64u(random_bytes(32));
        $_SESSION['wa_' . $purpose] = [$c, time()];
        return $c;
    }

    private static function takeChallenge(string $purpose): string
    {
        [$c, $ts] = $_SESSION['wa_' . $purpose] ?? ['', 0];
        unset($_SESSION['wa_' . $purpose]);
        if ($c === '' || time() - $ts > self::CHALLENGE_TTL) {
            throw new HttpError(400, 'De passkey-aanvraag is verlopen. Probeer het opnieuw.');
        }
        return $c;
    }

    /** @return array<string, mixed> opties voor navigator.credentials.create() */
    public static function registerOptions(array $u): array
    {
        $handle = $u['wa_handle'] ?? '';
        if ($handle === '' || $handle === null) {
            $handle = self::b64u(random_bytes(16));
            App::$db->prepare('UPDATE users SET wa_handle = ? WHERE username = ?')->execute([$handle, $u['username']]);
        }
        $st = App::$db->prepare('SELECT cred_id FROM passkeys WHERE username = ?');
        $st->execute([$u['username']]);
        return [
            'challenge' => self::challenge('reg'),
            'rp' => ['id' => self::rpId(), 'name' => self::ISSUER],
            'user' => ['id' => $handle, 'name' => $u['username'], 'displayName' => $u['fullname'] ?: $u['username']],
            'pubKeyCredParams' => [['type' => 'public-key', 'alg' => -7], ['type' => 'public-key', 'alg' => -8],
                ['type' => 'public-key', 'alg' => -257]],
            'authenticatorSelection' => ['residentKey' => 'required', 'requireResidentKey' => true, 'userVerification' => 'required'],
            'attestation' => 'none',
            'timeout' => 120000,
            'excludeCredentials' => array_map(fn($r) => ['type' => 'public-key', 'id' => $r['cred_id']], $st->fetchAll()),
        ];
    }

    public static function registerVerify(array $u, string $clientDataB64, string $attObjB64, string $name): void
    {
        $challenge = self::takeChallenge('reg');
        $cdRaw = self::b64uDecode($clientDataB64);
        self::checkClientData($cdRaw, 'webauthn.create', $challenge);
        $p = 0;
        $att = self::cbor(self::b64uDecode($attObjB64), $p);
        $auth = is_array($att) ? ($att['authData'] ?? '') : '';
        if (!is_string($auth) || strlen($auth) < 55) {
            throw new HttpError(400, 'Ongeldig antwoord van de passkey.');
        }
        $flags = self::checkAuthData($auth);
        if (!($flags & 0x40)) {
            throw new HttpError(400, 'De passkey stuurde geen sleutel mee.');
        }
        $count = unpack('N', substr($auth, 33, 4))[1];
        $len = unpack('n', substr($auth, 53, 2))[1];
        $credId = substr($auth, 55, $len);
        $p = 55 + $len;
        $cose = self::cbor($auth, $p);
        [$alg, $pub] = self::coseToKey($cose);
        $id = self::b64u($credId);
        $st = App::$db->prepare('SELECT COUNT(*) FROM passkeys WHERE cred_id = ?');
        $st->execute([$id]);
        if ((int)$st->fetchColumn() > 0) {
            throw new HttpError(400, 'Deze passkey is al toegevoegd.');
        }
        $name = mb_substr(trim($name), 0, 64) ?: 'Passkey';
        App::$db->prepare('INSERT INTO passkeys(username, cred_id, pubkey, alg, sign_count, name, created_at) VALUES(?,?,?,?,?,?,?)')
            ->execute([$u['username'], $id, $pub, $alg, $count, $name, time()]);
    }

    /** @return array<string, mixed> opties voor navigator.credentials.get() */
    public static function loginOptions(?string $user): array
    {
        $allow = [];
        if ($user !== null) {
            $st = App::$db->prepare('SELECT cred_id FROM passkeys WHERE username = ?');
            $st->execute([$user]);
            $allow = array_map(fn($r) => ['type' => 'public-key', 'id' => $r['cred_id']], $st->fetchAll());
        }
        return ['challenge' => self::challenge('login'), 'rpId' => self::rpId(), 'timeout' => 120000,
            'userVerification' => 'required', 'allowCredentials' => $allow];
    }

    /** Controleert een passkey-login; geeft de gebruikersnaam terug. */
    public static function loginVerify(string $credIdB64, string $clientDataB64, string $authDataB64, string $sigB64, ?string $expectUser): string
    {
        $challenge = self::takeChallenge('login');
        $credId = self::b64u(self::b64uDecode($credIdB64));
        $st = App::$db->prepare('SELECT * FROM passkeys WHERE cred_id = ?');
        $st->execute([$credId]);
        $pk = $st->fetch();
        if (!$pk || ($expectUser !== null && $pk['username'] !== $expectUser)) {
            throw new HttpError(403, 'Deze passkey is hier niet bekend.');
        }
        $cdRaw = self::b64uDecode($clientDataB64);
        self::checkClientData($cdRaw, 'webauthn.get', $challenge);
        $auth = self::b64uDecode($authDataB64);
        if (strlen($auth) < 37) {
            throw new HttpError(400, 'Ongeldig antwoord van de passkey.');
        }
        self::checkAuthData($auth);
        $signed = $auth . hash('sha256', $cdRaw, true);
        $sig = self::b64uDecode($sigB64);
        $ok = match ((int)$pk['alg']) {
            -8 => sodium_crypto_sign_verify_detached($sig, $signed, base64_decode(substr($pk['pubkey'], 8))),
            -7, -257 => openssl_verify($signed, $sig, $pk['pubkey'], OPENSSL_ALGO_SHA256) === 1,
            default => false,
        };
        if (!$ok) {
            throw new HttpError(403, 'De handtekening van de passkey klopt niet.');
        }
        $count = unpack('N', substr($auth, 33, 4))[1];
        if (($count > 0 || (int)$pk['sign_count'] > 0) && $count <= (int)$pk['sign_count']) {
            throw new HttpError(403, 'Deze passkey lijkt gekopieerd (teller klopt niet). Verwijder hem en voeg hem opnieuw toe.');
        }
        App::$db->prepare('UPDATE passkeys SET sign_count = ?, last_used = ? WHERE id = ?')->execute([$count, time(), $pk['id']]);
        return $pk['username'];
    }

    private static function checkClientData(string $raw, string $type, string $challenge): void
    {
        $cd = json_decode($raw, true);
        if (!is_array($cd) || ($cd['type'] ?? '') !== $type || !is_string($cd['challenge'] ?? null)
            || !hash_equals($challenge, $cd['challenge'])) {
            throw new HttpError(400, 'De passkey-aanvraag klopt niet (challenge). Probeer het opnieuw.');
        }
        $o = parse_url((string)($cd['origin'] ?? ''));
        $host = strtolower($o['host'] ?? '');
        $scheme = $o['scheme'] ?? '';
        if ($host !== self::rpId() || !($scheme === 'https' || ($scheme === 'http' && $host === 'localhost'))) {
            throw new HttpError(400, 'Passkeys werken alleen via https://' . self::rpId() . '.');
        }
    }

    /** Controleert rpIdHash en de vlaggen (aanwezig + geverifieerd); geeft de vlaggen terug. */
    private static function checkAuthData(string $auth): int
    {
        if (!hash_equals(hash('sha256', self::rpId(), true), substr($auth, 0, 32))) {
            throw new HttpError(400, 'De passkey hoort bij een andere site.');
        }
        $flags = ord($auth[32]);
        if (!($flags & 0x01) || !($flags & 0x04)) {
            throw new HttpError(400, 'De passkey is niet bevestigd met vingerafdruk, gezicht of pincode.');
        }
        return $flags;
    }

    /** COSE-sleutel → [alg, PEM (of "ed25519:" + base64)] */
    private static function coseToKey(mixed $c): array
    {
        $bin = fn(int $k, int $len = 0) => is_array($c) && is_string($c[$k] ?? null) && ($len === 0 || strlen($c[$k]) === $len);
        if (!is_array($c)) {
            throw new HttpError(400, 'Onbekend sleutelformaat van de passkey.');
        }
        $kty = $c[1] ?? null;
        $alg = $c[3] ?? null;
        if ($kty === 2 && $alg === -7 && ($c[-1] ?? null) === 1 && $bin(-2, 32) && $bin(-3, 32)) {
            $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . "\x04" . $c[-2] . $c[-3];
            return [-7, self::pem($der)];
        }
        if ($kty === 3 && $alg === -257 && $bin(-1) && $bin(-2)) {
            $rsa = self::der(0x30, self::derInt($c[-1]) . self::derInt($c[-2]));
            $der = self::der(0x30, hex2bin('300d06092a864886f70d0101010500') . self::der(0x03, "\x00" . $rsa));
            return [-257, self::pem($der)];
        }
        if ($kty === 1 && $alg === -8 && ($c[-1] ?? null) === 6 && $bin(-2, 32)) {
            return [-8, 'ed25519:' . base64_encode($c[-2])];
        }
        throw new HttpError(400, 'Dit type passkey wordt niet ondersteund.');
    }

    private static function der(int $tag, string $body): string
    {
        $l = strlen($body);
        if ($l < 128) {
            $len = chr($l);
        } else {
            $b = ltrim(pack('N', $l), "\0");
            $len = chr(0x80 | strlen($b)) . $b;
        }
        return chr($tag) . $len . $body;
    }

    private static function derInt(string $v): string
    {
        $v = ltrim($v, "\0");
        if ($v === '' || (ord($v[0]) & 0x80)) {
            $v = "\0" . $v;
        }
        return self::der(0x02, $v);
    }

    private static function pem(string $der): string
    {
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    /** Minimale CBOR-decoder (RFC 8949, alleen vaste lengtes); $p wijst naar het volgende byte. */
    public static function cbor(string $b, int &$p, int $depth = 0): mixed
    {
        if ($depth > 16 || $p >= strlen($b)) {
            throw new HttpError(400, 'Ongeldige CBOR-gegevens.');
        }
        $ib = ord($b[$p++]);
        $mt = $ib >> 5;
        $ai = $ib & 31;
        $need = function (int $n) use (&$p, $b): void {
            if ($n < 0 || $p + $n > strlen($b)) {
                throw new HttpError(400, 'Ongeldige CBOR-gegevens.');
            }
        };
        if ($ai < 24) {
            $len = $ai;
        } elseif ($ai <= 27) {
            $n = 1 << ($ai - 24);
            $need($n);
            $len = 0;
            for ($i = 0; $i < $n; $i++) {
                $len = ($len << 8) | ord($b[$p++]);
            }
        } else {
            throw new HttpError(400, 'Ongeldige CBOR-gegevens.');
        }
        switch ($mt) {
            case 0:
                return $len;
            case 1:
                return -1 - $len;
            case 2:
            case 3:
                $need($len);
                $s = substr($b, $p, $len);
                $p += $len;
                return $s;
            case 4:
                $a = [];
                for ($i = 0; $i < $len; $i++) {
                    $a[] = self::cbor($b, $p, $depth + 1);
                }
                return $a;
            case 5:
                $m = [];
                for ($i = 0; $i < $len; $i++) {
                    $k = self::cbor($b, $p, $depth + 1);
                    $m[is_int($k) || is_string($k) ? $k : ''] = self::cbor($b, $p, $depth + 1);
                }
                return $m;
            case 6:
                return self::cbor($b, $p, $depth + 1);
            default:
                return match ($ai) {
                    20 => false,
                    21 => true,
                    default => null,
                };
        }
    }

    // ------------------------------------------------------------ codering
    public static function b64u(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    public static function b64uDecode(string $s): string
    {
        $r = base64_decode(strtr($s, '-_', '+/'), true);
        if ($r === false) {
            throw new HttpError(400, 'Ongeldige gegevens.');
        }
        return $r;
    }

    public static function base32(string $raw): string
    {
        $alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $bits = '';
        foreach (str_split($raw) as $c) {
            $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 5) as $chunk) {
            $out .= $alpha[bindec(str_pad($chunk, 5, '0'))];
        }
        return $out;
    }

    public static function base32Decode(string $s): string
    {
        $alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $bits = '';
        foreach (str_split(strtoupper(rtrim($s, '='))) as $c) {
            $i = strpos($alpha, $c);
            if ($i !== false) {
                $bits .= str_pad(decbin($i), 5, '0', STR_PAD_LEFT);
            }
        }
        $out = '';
        foreach (str_split($bits, 8) as $chunk) {
            if (strlen($chunk) === 8) {
                $out .= chr(bindec($chunk));
            }
        }
        return $out;
    }
}
