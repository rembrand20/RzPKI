<?php
declare(strict_types=1);

namespace RzPKI;

/**
 * Sleutelkluis voor privésleutels die het portal maakt.
 *
 * Elke privésleutel wordt versleuteld met een eigen willekeurige sleutel (DEK, XSalsa20-Poly1305). Die DEK
 * wordt met twee sloten afgesloten:
 *   1. de eigenaar: sealed box naar het persoonlijke X25519-sleutelpaar van de gebruiker. Het geheime deel
 *      daarvan staat versleuteld met het accountwachtwoord (Argon2id); de server kent het wachtwoord niet.
 *   2. de beheerder: ML-KEM-1024 + X25519 naar de publieke kluissleutel (rzpki-vault kv-seal). Het geheime
 *      deel bewaart de beheerder extern, net als de root-sleutel.
 * Bij een download wordt alleen in het geheugen ontsleuteld; het versleutelde bestand blijft ongewijzigd.
 *
 * Bestand keys/<id>.kv (JSON, v2): {v, owner, nonce, ct, u, u_fp, k, k_fp}
 * Oude bestanden (v1, *.enc) zijn versleuteld met het downloadwachtwoord van de aanvraag en worden bij de
 * eerste download met dat wachtwoord omgezet naar v2.
 */
final class KeyVault
{
    private const OPS = SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE;
    private const MEM = SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE * 2;

    // ------------------------------------------------------------ rzpki-vault (post-quantum kluis)
    private static function bin(): string
    {
        return getenv('RZPKI_VAULT_BIN') ?: '/usr/local/bin/rzpki-vault';
    }

    /** @return array<string, mixed> */
    private static function vault(string $cmd, array $input = []): array
    {
        $p = proc_open([self::bin(), $cmd], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($p)) {
            throw new \RuntimeException('rzpki-vault kon niet starten');
        }
        fwrite($pipes[0], json_encode($input));
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]);
        $err = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($p);
        if ($code !== 0) {
            $msg = trim((string)$err);
            $msg = ($i = strrpos($msg, 'FOUT:')) !== false ? trim(substr($msg, $i + 5)) : ($msg ?: "rzpki-vault $cmd mislukt");
            throw new HttpError(400, $msg);
        }
        return json_decode((string)$out, true) ?: [];
    }

    public static function vaultActive(): bool
    {
        return App::setting('keyvault_pub') !== '';
    }

    /** Nieuw kluis-sleutelpaar; de publieke sleutel wordt pas actief na controle (confirm). */
    public static function vaultNew(): array
    {
        return self::vault('kv-keygen');
    }

    /** Controleert of een geüploade kluissleutel bij $pub hoort; geeft de vingerafdruk. */
    public static function vaultCheck(string $keyText, string $pub): string
    {
        return (string)(self::vault('kv-check', ['key' => $keyText, 'pub' => $pub])['fingerprint'] ?? '');
    }

    // ------------------------------------------------------------ persoonlijk sleutelpaar
    /** Maakt het sleutelpaar van een gebruiker als dat nog niet bestaat (wachtwoord is bekend en klopt). */
    public static function ensureUserKey(string $user, string $password): void
    {
        $u = App::getUser($user);
        if ($u && empty($u['uk_pub'])) {
            self::newUserKey($user, $password);
        }
    }

    /** Nieuw sleutelpaar (bijv. na een wachtwoordreset door een beheerder): oude sloten werken dan niet meer. */
    public static function newUserKey(string $user, string $password): void
    {
        $kp = sodium_crypto_box_keypair();
        App::$db->prepare('UPDATE users SET uk_pub = ?, uk_sec = ? WHERE username = ?')->execute([
            base64_encode(sodium_crypto_box_publickey($kp)), self::lockSecret(sodium_crypto_box_secretkey($kp), $password), $user]);
        sodium_memzero($kp);
    }

    /** Wachtwoord gewijzigd door de gebruiker zelf: hetzelfde sleutelpaar, opnieuw afgesloten. */
    public static function changeUserPassword(string $user, string $old, string $new): void
    {
        $u = App::getUser($user);
        if (!$u || empty($u['uk_pub'])) {
            self::newUserKey($user, $new);
            return;
        }
        $sk = self::unlockSecret((string)$u['uk_sec'], $old);
        if ($sk === null) {
            self::newUserKey($user, $new);
            return;
        }
        App::$db->prepare('UPDATE users SET uk_sec = ? WHERE username = ?')->execute([self::lockSecret($sk, $new), $user]);
        sodium_memzero($sk);
    }

    private static function lockSecret(string $sk, string $password): string
    {
        $salt = random_bytes(SODIUM_CRYPTO_PWHASH_SALTBYTES);
        $k = sodium_crypto_pwhash(SODIUM_CRYPTO_SECRETBOX_KEYBYTES, $password, $salt, self::OPS, self::MEM,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13);
        $n = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ct = sodium_crypto_secretbox($sk, $n, $k);
        sodium_memzero($k);
        return json_encode(['ops' => self::OPS, 'mem' => self::MEM, 'salt' => base64_encode($salt),
            'nonce' => base64_encode($n), 'ct' => base64_encode($ct)]);
    }

    private static function unlockSecret(string $blob, string $password): ?string
    {
        $j = json_decode($blob, true);
        if (!is_array($j)) {
            return null;
        }
        $k = sodium_crypto_pwhash(SODIUM_CRYPTO_SECRETBOX_KEYBYTES, $password, base64_decode($j['salt']),
            (int)$j['ops'], (int)$j['mem'], SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13);
        $sk = sodium_crypto_secretbox_open(base64_decode($j['ct']), base64_decode($j['nonce']), $k);
        sodium_memzero($k);
        return $sk === false ? null : $sk;
    }

    /** Sleutelpaar (secret+public) van de gebruiker, ontgrendeld met het accountwachtwoord. */
    private static function userKeypair(array $u, string $password): ?string
    {
        if (empty($u['uk_pub']) || ($sk = self::unlockSecret((string)$u['uk_sec'], $password)) === null) {
            return null;
        }
        $kp = sodium_crypto_box_keypair_from_secretkey_and_publickey($sk, base64_decode($u['uk_pub']));
        sodium_memzero($sk);
        return $kp;
    }

    private static function fp(string $pubB64): string
    {
        return substr(hash('sha256', $pubB64), 0, 16);
    }

    // ------------------------------------------------------------ bestanden
    public static function path(string $file): string
    {
        return App::$data . '/keys/' . basename($file);
    }

    /** @return array<string, mixed>|null */
    public static function read(string $file): ?array
    {
        $f = self::path($file);
        if ($file === '' || !is_file($f)) {
            return null;
        }
        $j = json_decode((string)file_get_contents($f), true);
        return is_array($j) ? $j : null;
    }

    private static function write(string $file, array $j): void
    {
        $f = self::path($file);
        $old = umask(0077);
        file_put_contents("$f.new", json_encode($j), LOCK_EX);
        umask($old);
        rename("$f.new", $f);
    }

    /** Versleutelt een nieuwe privésleutel voor $owner; geeft de bestandsnaam. */
    public static function store(string $keyPem, string $owner): string
    {
        $u = App::getUser($owner);
        if (!$u || empty($u['uk_pub'])) {
            throw new HttpError(400, 'Je persoonlijke sleutelslot ontbreekt nog. Vul je wachtwoord in om het aan te maken.');
        }
        $file = bin2hex(random_bytes(12)) . '.kv';
        self::write($file, self::seal($keyPem, $u));
        return $file;
    }

    /** @return array<string, mixed> */
    private static function seal(string $keyPem, array $u): array
    {
        $dek = sodium_crypto_secretbox_keygen();
        $n = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $j = ['v' => 2, 'owner' => $u['username'], 'nonce' => base64_encode($n),
            'ct' => base64_encode(sodium_crypto_secretbox($keyPem, $n, $dek))];
        self::lockOwner($j, $dek, $u);
        self::lockVault($j, $dek);
        sodium_memzero($dek);
        return $j;
    }

    private static function lockOwner(array &$j, string $dek, array $u): void
    {
        $j['u'] = base64_encode(sodium_crypto_box_seal($dek, base64_decode($u['uk_pub'])));
        $j['u_fp'] = self::fp($u['uk_pub']);
    }

    private static function lockVault(array &$j, string $dek): void
    {
        $pub = App::setting('keyvault_pub');
        if ($pub === '') {
            $j['k'] = $j['k_fp'] = null;
            return;
        }
        $r = self::vault('kv-seal', ['pub' => $pub, 'items' => [base64_encode($dek)]]);
        $j['k'] = $r['items'][0] ?? null;
        $j['k_fp'] = App::setting('keyvault_fp');
    }

    private static function decryptWith(array $j, string $dek): ?string
    {
        $pem = sodium_crypto_secretbox_open(base64_decode($j['ct']), base64_decode($j['nonce']), $dek);
        return $pem === false ? null : $pem;
    }

    /** Status van een sleutelbestand voor de weergave. */
    public static function state(string $file): array
    {
        $j = self::read($file);
        if (!$j) {
            return ['present' => false];
        }
        if (($j['v'] ?? 1) === 1) {
            return ['present' => true, 'legacy' => true, 'vault' => false, 'owner_ok' => true];
        }
        $u = App::getUser((string)$j['owner']);
        return ['present' => true, 'legacy' => false,
            'vault' => !empty($j['k']) && ($j['k_fp'] ?? '') === App::setting('keyvault_fp'),
            'owner_ok' => $u && !empty($u['uk_pub']) && ($j['u_fp'] ?? '') === self::fp($u['uk_pub'])];
    }

    /**
     * Opent sleutels als eigenaar. $files: [id => bestandsnaam]. Geeft [id => PEM] terug.
     * Oude (v1) bestanden gaan met het downloadwachtwoord en worden daarna omgezet naar v2.
     * Ontbrekende of verouderde sloten (kluis, eigenaar) worden meteen bijgewerkt.
     * @return array<int|string, string>
     */
    public static function openAsOwner(array $u, string $password, array $files): array
    {
        $kp = self::userKeypair($u, $password);
        $out = [];
        foreach ($files as $id => $file) {
            $j = self::read($file);
            if (!$j) {
                continue;
            }
            if (($j['v'] ?? 1) === 1) {
                $pem = Crypto::openKey((string)file_get_contents(self::path($file)), $password);
                if ($pem !== null) {
                    $out[$id] = $pem;
                    if (!empty($u['uk_pub'])) { // omzetten naar de kluis (v2)
                        $new = bin2hex(random_bytes(12)) . '.kv';
                        self::write($new, self::seal($pem, $u));
                        App::$db->prepare('UPDATE requests SET key_file = ? WHERE key_file = ?')->execute([$new, $file]);
                        self::wipeFile($file);
                        App::audit('key_migrated', "$file -> $new");
                    }
                }
                continue;
            }
            if ($kp === null || ($j['owner'] ?? '') !== $u['username']) {
                continue;
            }
            $dek = sodium_crypto_box_seal_open(base64_decode((string)$j['u']), $kp);
            if ($dek === false) {
                continue;
            }
            $pem = self::decryptWith($j, $dek);
            if ($pem !== null) {
                $out[$id] = $pem;
                if (self::vaultActive() && ($j['k_fp'] ?? '') !== App::setting('keyvault_fp')) {
                    self::lockVault($j, $dek);
                    self::write($file, $j);
                }
            }
            sodium_memzero($dek);
        }
        if ($kp !== null) {
            sodium_memzero($kp);
        }
        return $out;
    }

    /**
     * Opent sleutels met de kluissleutel van de beheerder. @return array<int|string, string> [id => PEM]
     */
    public static function openWithVault(string $vaultKey, array $files): array
    {
        $deks = self::vaultDeks($vaultKey, $files);
        $out = [];
        foreach ($deks as $id => [$j, $dek]) {
            if (($pem = self::decryptWith($j, $dek)) !== null) {
                $out[$id] = $pem;
            }
            sodium_memzero($dek);
        }
        return $out;
    }

    /** @return array<int|string, array{0: array, 1: string}> [id => [json, dek]] */
    private static function vaultDeks(string $vaultKey, array $files): array
    {
        $pub = App::setting('keyvault_pub');
        if ($pub === '') {
            throw new HttpError(409, 'De sleutelkluis is nog niet ingesteld.');
        }
        $items = [];
        $js = [];
        foreach ($files as $id => $file) {
            $j = self::read($file);
            if ($j && ($j['v'] ?? 1) === 2 && !empty($j['k']) && ($j['k_fp'] ?? '') === App::setting('keyvault_fp')) {
                $items[] = $j['k'];
                $js[] = [$id, $j];
            }
        }
        if (!$items) {
            self::vaultCheck($vaultKey, $pub); // geeft de juiste foutmelding bij een verkeerde sleutel
            return [];
        }
        $r = self::vault('kv-open', ['key' => $vaultKey, 'pub' => $pub, 'items' => $items]);
        $out = [];
        foreach ($js as $i => [$id, $j]) {
            $d = $r['items'][$i] ?? null;
            if (is_string($d)) {
                $out[$id] = [$j, base64_decode($d)];
            }
        }
        return $out;
    }

    /**
     * Sloten van een gebruiker opnieuw koppelen aan zijn huidige sleutelpaar (na een wachtwoordreset door een
     * beheerder), met de kluissleutel. @return array{0: int, 1: int} [gekoppeld, niet te herstellen]
     */
    public static function relinkUser(string $vaultKey, string $user): array
    {
        $u = App::getUser($user) ?? throw new HttpError(404, 'Onbekende gebruiker');
        if (empty($u['uk_pub'])) {
            throw new HttpError(409, "$user heeft nog geen persoonlijk sleutelslot. Laat $user eerst één keer met wachtwoord inloggen.");
        }
        $st = App::$db->prepare("SELECT id, key_file FROM requests WHERE requester = ? AND key_file IS NOT NULL AND key_file <> ''");
        $st->execute([$user]);
        $todo = [];
        $broken = 0;
        foreach ($st->fetchAll() as $r) {
            $s = self::state($r['key_file']);
            if ($s['present'] && !$s['legacy'] && !$s['owner_ok']) {
                if ($s['vault']) {
                    $todo[$r['id']] = $r['key_file'];
                } else {
                    $broken++;
                }
            }
        }
        $done = 0;
        foreach (self::vaultDeks($vaultKey, $todo) as $id => [$j, $dek]) {
            self::lockOwner($j, $dek, $u);
            self::write($todo[$id], $j);
            sodium_memzero($dek);
            $done++;
        }
        return [$done, $broken + count($todo) - $done];
    }

    /**
     * Nieuwe kluissleutel activeren (na controle). Met de oude kluissleutel worden alle beheerderssloten meteen
     * omgezet; zonder gebeurt dat per sleutel bij de volgende download door de eigenaar. @return int omgezet
     */
    public static function activate(string $pub, string $fp, string $oldKey = ''): int
    {
        $deks = $files = [];
        if ($oldKey !== '' && self::vaultActive()) {
            $st = App::$db->query("SELECT id, key_file FROM requests WHERE key_file IS NOT NULL AND key_file <> ''");
            $files = array_column($st->fetchAll(), 'key_file', 'id');
            $deks = self::vaultDeks($oldKey, $files);
        }
        App::saveSettings(['keyvault_pub' => $pub, 'keyvault_fp' => $fp, 'keyvault_pending_pub' => '']);
        $n = 0;
        foreach ($deks as $id => [$j, $dek]) {
            self::lockVault($j, $dek);
            self::write($files[$id], $j);
            sodium_memzero($dek);
            $n++;
        }
        return $n;
    }

    public static function wipeFile(string $file): void
    {
        $f = self::path($file);
        if ($file !== '' && is_file($f)) {
            file_put_contents($f, str_repeat("\0", (int)filesize($f)));
            unlink($f);
        }
    }

    /** Sleutels wissen van certificaten die langer dan 30 dagen verlopen zijn (max. 1x per uur). */
    public static function purgeExpired(): void
    {
        if ((int)App::setting('key_purge_try') > time() - 3600) {
            return;
        }
        App::saveSettings(['key_purge_try' => (string)time()]);
        $st = App::$db->query("SELECT * FROM requests WHERE key_file IS NOT NULL AND key_file <> '' AND status = 'issued'");
        foreach ($st->fetchAll() as $r) {
            try {
                $na = Crypto::certInfo((string)$r['cert_pem'])['not_after'];
            } catch (\Throwable) {
                continue;
            }
            if ($na < time() - 30 * 86400) {
                Requests::deleteKey($r);
                App::audit('key_purged', "#{$r['id']} {$r['cn']} (30 dagen na verlopen)", 'system');
            }
        }
    }

    /** @return array{total: int, vault: int, legacy: int, unlinked: array<string, int>} */
    public static function stats(): array
    {
        $out = ['total' => 0, 'vault' => 0, 'legacy' => 0, 'unlinked' => []];
        $st = App::$db->query("SELECT requester, key_file FROM requests WHERE key_file IS NOT NULL AND key_file <> ''");
        foreach ($st->fetchAll() as $r) {
            $s = self::state($r['key_file']);
            if (!$s['present']) {
                continue;
            }
            $out['total']++;
            $out['vault'] += $s['vault'] ? 1 : 0;
            $out['legacy'] += !empty($s['legacy']) ? 1 : 0;
            if (empty($s['legacy']) && !$s['owner_ok']) {
                $out['unlinked'][$r['requester']] = ($out['unlinked'][$r['requester']] ?? 0) + 1;
            }
        }
        return $out;
    }
}
