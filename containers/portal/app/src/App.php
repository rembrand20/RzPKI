<?php
declare(strict_types=1);

namespace RzPKI;

use PDO;

/** Kern: configuratie, database, sessie, CSRF, gebruikers, audit, views. */
final class App
{
    public const ROLES = ['admin' => 'Beheerder', 'approver' => 'Goedkeurder', 'requester' => 'Aanvrager'];
    public const DEFAULTS = [
        'fqdn' => 'pki.thuis.example.nl', 'org' => 'RzPKI', 'country' => 'NL',
        'root_cn' => 'RzPKI Root CA', 'root_days' => '7300', 'root_key' => 'rsa4096', 'root_crl_days' => '180',
        'name_constraints' => '', 'portal_sans' => '', 'keyvault_pub' => '', 'keyvault_fp' => '', 'keyvault_pending_pub' => '', 'key_purge_try' => '0', 'ca_config_v' => '1',
        'ica_cn' => 'RzPKI Issuing CA', 'ica_days' => '3650', 'ica_key' => 'rsa3072',
        'acme_days' => '90', 'web_days' => '397', 'client_days' => '397', 'code_days' => '1095',
        'allow_self_approve' => '1',
        'mfa_admins' => '1', 'mfa_all' => '0',
        'smtp_host' => '', 'smtp_port' => '587', 'smtp_security' => 'starttls', 'smtp_user' => '', 'smtp_pass' => '',
        'smtp_from' => '', 'smtp_from_name' => '', 'smtp_verify' => '1',
        'notify_access' => '1', 'notify_requests' => '1', 'notify_decisions' => '1', 'notify_system' => '1',
        'notify_expiry' => '1', 'notify_network' => '1', 'notify_weekly' => '1',
        // Home Assistant
        'ha_enabled' => '0', 'ha_url' => '', 'ha_token' => '', 'ha_verify' => '1', 'ha_last_ok' => '0', 'ha_last_error' => '', 'ha_last_error_at' => '0',
        'update_auto' => '0', 'update_time' => '03:30', 'update_channel' => 'releases', 'update_mailed' => '', 'ops_mailed' => '',
        'backup_auto' => '0', 'backup_time' => '02:15', 'backup_type' => 'full', 'backup_freq' => 'daily', 'backup_weekday' => '7',
        'backup_keep' => '7', 'backup_keep_local' => '3', 'backup_target' => '{}', 'backup_fp' => '',
        // netwerkscan
        'scan_targets' => '', 'scan_ports' => Network::DEFAULT_PORTS, 'scan_auto' => '', 'scan_time' => '04:10',
        'scan_started' => '0', 'scan_mailed' => '', 'scan_mailed_at' => '0', 'scan_running_id' => '', 'scan_imported' => '', 'scan_last' => '0',
        // status (niet via instellingen-formulier)
        'root_installed' => '0', 'root_pem' => '', 'ica_installed' => '0', 'ica_pem' => '',
        // root vervangen (passphrase kwijt): generatie, vorige root/intermediate tijdens de overgang, voortgang
        'root_gen' => '1', 'root_prev_pem' => '', 'ica_prev_pem' => '', 'root_replaced_at' => '', 'root_replace' => '',
    ];

    public static PDO $db;
    public static string $data;
    private static ?array $settingsCache = null;
    private static ?array $user = null;

    public static function boot(): void
    {
        self::$data = getenv('RZPKI_DATA') ?: '/var/lib/rzpki';
        foreach (['', '/tls', '/keys', '/provisioners', '/public', '/gnupg', '/cache'] as $d) {
            if (!is_dir(self::$data . $d)) {
                @mkdir(self::$data . $d, 0700, true);
            }
        }
        $dsn = getenv('DB_DSN') ?: sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4',
            getenv('DB_HOST') ?: 'rzpki-db', getenv('DB_NAME') ?: 'rzpki_portal');
        self::$db = new PDO($dsn, getenv('DB_USER') ?: null, getenv('DB_PASS') ?: null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        self::migrate();
    }

    private static function migrate(): void
    {
        $sqlite = self::$db->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite';
        $ai = $sqlite ? 'INTEGER PRIMARY KEY AUTOINCREMENT' : 'INT AUTO_INCREMENT PRIMARY KEY';
        $text = $sqlite ? 'TEXT' : 'MEDIUMTEXT';
        $stmts = [
            "CREATE TABLE IF NOT EXISTS settings (k VARCHAR(64) PRIMARY KEY, v $text)",
            "CREATE TABLE IF NOT EXISTS users (username VARCHAR(32) PRIMARY KEY, fullname VARCHAR(128), email VARCHAR(190),
                role VARCHAR(16) NOT NULL, pwhash VARCHAR(255) NOT NULL, active TINYINT DEFAULT 1, created_at INT)",
            "CREATE TABLE IF NOT EXISTS requests (id $ai, kind VARCHAR(16), cn VARCHAR(255), sans $text, csr $text,
                key_file VARCHAR(64), requester VARCHAR(32), source VARCHAR(16), status VARCHAR(16), serial_hex VARCHAR(80),
                cert_pem $text, chain_pem $text, note $text, error $text, decided_by VARCHAR(32), decided_at INT, created_at INT)",
            "CREATE TABLE IF NOT EXISTS tokens (id $ai, username VARCHAR(32), name VARCHAR(64), token_hash CHAR(64),
                auto_approve TINYINT DEFAULT 0, last_used INT, created_at INT)",
            "CREATE TABLE IF NOT EXISTS audit (id $ai, ts INT, username VARCHAR(32), action VARCHAR(64), detail $text, ip VARCHAR(64))",
            "CREATE TABLE IF NOT EXISTS passkeys (id $ai, username VARCHAR(32) NOT NULL, cred_id VARCHAR(512) NOT NULL, pubkey $text,
                alg INT, sign_count BIGINT DEFAULT 0, name VARCHAR(64), created_at INT, last_used INT)",
            "CREATE TABLE IF NOT EXISTS recovery_codes (id $ai, username VARCHAR(32) NOT NULL, code_hash CHAR(64) NOT NULL,
                created_at INT, used_at INT)",
            "CREATE TABLE IF NOT EXISTS templates (id $ai, slug VARCHAR(16) NOT NULL UNIQUE, name VARCHAR(64) NOT NULL, cfg $text,
                active TINYINT DEFAULT 1, sort INT DEFAULT 0, created_at INT, updated_at INT)",
            "CREATE TABLE IF NOT EXISTS template_access (id $ai, template_id INT NOT NULL, username VARCHAR(32) NOT NULL,
                status VARCHAR(12) NOT NULL, reason $text, decided_by VARCHAR(32), decided_at INT, decision_note $text,
                expires_at INT, created_at INT)",
        ];
        foreach ($stmts as $s) {
            self::$db->exec($s);
        }
        Network::migrate($ai, $text);
        Monitor::migrate($ai, $text);
        Deployments::migrate($ai, $text);
        Cas::migrate($ai, $text);
        Ssh::migrate($ai, $text);
        // kolommen toegevoegd in latere versies
        foreach (['requests' => ['key_downloaded_at INT', 'template_id INT', 'days INT', "ca VARCHAR(16) NOT NULL DEFAULT ''"], 'tokens' => ['can_revoke TINYINT DEFAULT 0'],
                  'users' => ['totp_secret VARCHAR(255)', 'totp_last BIGINT', 'wa_handle VARCHAR(64)', 'uk_pub VARCHAR(64)', 'uk_sec TEXT']] as $tbl => $cols) {
            foreach ($cols as $col) {
                try {
                    self::$db->exec("ALTER TABLE $tbl ADD COLUMN $col");
                } catch (\PDOException) {
                    // bestaat al
                }
            }
        }
        self::removePlainKeys();
        try {
            Templates::seed();
        } catch (\Throwable $e) {
            error_log('templates: ' . $e->getMessage());
        }
        try {
            Pki::repairPublicPems();
        } catch (\Throwable $e) {
            error_log('repairPublicPems: ' . $e->getMessage());
        }
    }

    /**
     * Oudere versies bewaarden privésleutels onversleuteld (keys/*.key). Die worden eenmalig
     * gewist; nieuwe sleutels staan alleen versleuteld met het wachtwoord van de aanvrager.
     */
    private static function removePlainKeys(): void
    {
        $old = glob(self::$data . '/keys/*.key') ?: [];
        if (!$old) {
            return;
        }
        foreach ($old as $f) {
            file_put_contents($f, str_repeat("\0", (int)filesize($f)));
            unlink($f);
        }
        self::$db->exec("UPDATE requests SET key_file = NULL WHERE key_file LIKE '%.key'");
        self::audit('plain_keys_removed', count($old) . ' onversleutelde privésleutel(s) van de server gewist', 'system');
    }

    // ------------------------------------------------------------ settings
    public static function settings(): array
    {
        if (self::$settingsCache === null) {
            $s = self::DEFAULTS + Pushover::defaults() + Ssh::defaults();
            foreach (self::$db->query('SELECT k, v FROM settings') as $r) {
                $s[$r['k']] = $r['v'];
            }
            self::$settingsCache = $s;
        }
        return self::$settingsCache;
    }

    public static function setting(string $k): string
    {
        return (string)(self::settings()[$k] ?? '');
    }

    public static function saveSettings(array $kv): void
    {
        $sqlite = self::$db->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite';
        $sql = $sqlite ? 'INSERT OR REPLACE INTO settings(k, v) VALUES(?, ?)'
            : 'INSERT INTO settings(k, v) VALUES(?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)';
        $st = self::$db->prepare($sql);
        foreach ($kv as $k => $v) {
            $st->execute([$k, (string)$v]);
        }
        self::$settingsCache = null;
    }

    // ------------------------------------------------------------ lokale geheimen
    /** Sleutel voor geheimen in de database (bijv. het SMTP-wachtwoord); staat alleen op het portal-volume. */
    private static function localKey(): string
    {
        $f = self::$data . '/secret.key';
        if (!is_file($f)) {
            $tmp = $f . '.' . bin2hex(random_bytes(4));
            file_put_contents($tmp, random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES));
            chmod($tmp, 0600);
            if (!@link($tmp, $f)) {
                // bestond al (andere request was sneller)
            }
            unlink($tmp);
        }
        $k = (string)file_get_contents($f);
        if (strlen($k) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new \RuntimeException('secret.key is beschadigd');
        }
        return $k;
    }

    public static function seal(string $plain): string
    {
        if ($plain === '') {
            return '';
        }
        $n = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        return 'sb1:' . base64_encode($n . sodium_crypto_secretbox($plain, $n, self::localKey()));
    }

    public static function unseal(string $blob): string
    {
        if (!str_starts_with($blob, 'sb1:')) {
            return $blob;
        }
        $raw = base64_decode(substr($blob, 4));
        $p = sodium_crypto_secretbox_open(substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), self::localKey());
        return $p === false ? '' : $p;
    }

    // ------------------------------------------------------------ sessie & auth
    public static function startSession(): void
    {
        session_name('rzpki');
        session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => !empty($_SERVER['HTTPS']),
            'httponly' => true, 'samesite' => 'Strict']);
        session_start();
        if (isset($_SESSION['last']) && time() - $_SESSION['last'] > 8 * 3600) {
            session_unset();
        }
        $_SESSION['last'] = time();
    }

    public static function csrf(): string
    {
        return $_SESSION['csrf'] ??= bin2hex(random_bytes(24));
    }

    public static function checkCsrf(): void
    {
        $t = $_POST['_token'] ?? '';
        if (!is_string($t) || !hash_equals($_SESSION['csrf'] ?? '', $t)) {
            throw new HttpError(400, 'Sessie verlopen of ongeldig formulier. Ververs de pagina en probeer opnieuw.');
        }
    }

    public static function user(): ?array
    {
        if (self::$user === null && !empty($_SESSION['user'])) {
            $u = self::getUser($_SESSION['user']);
            self::$user = ($u && $u['active']) ? $u : null;
            if (!self::$user) {
                unset($_SESSION['user']);
            }
        }
        return self::$user;
    }

    public static function setApiUser(array $u): void
    {
        self::$user = $u;
    }

    public static function can(string ...$roles): bool
    {
        $u = self::user();
        return $u && ($u['role'] === 'admin' || in_array($u['role'], $roles, true));
    }

    /** Zet een route aan die ook werkt als de verplichte 2FA nog niet is ingesteld (account-pagina). */
    public static bool $mfaSetupRoute = false;

    public static function require(string ...$roles): array
    {
        $u = self::user();
        if (!$u) {
            throw new Redirect('/login?next=' . urlencode($_SERVER['REQUEST_URI'] ?? '/'));
        }
        if (!self::$mfaSetupRoute && !empty($_SESSION['user']) && self::mfaMissing()) {
            self::flash('Stel eerst tweestapsverificatie in: een authenticator-app of een passkey. Dit is verplicht voor je account.', 'warn');
            throw new Redirect('/account');
        }
        if ($roles && !self::can(...$roles)) {
            throw new HttpError(403, 'Je hebt hier geen rechten voor.');
        }
        return $u;
    }

    /** Ingelogd via de sessie, 2FA verplicht, maar nog geen tweede factor ingesteld. */
    public static function mfaMissing(): bool
    {
        $u = self::user();
        return $u && !empty($_SESSION['user']) && Mfa::required($u) && !Mfa::enabled($u['username']);
    }

    /** Rondt een geslaagde login af (wachtwoord, wachtwoord + 2FA, of passkey). */
    public static function login(array $u, string $method, string $next = '/'): string
    {
        session_regenerate_id(true);
        $_SESSION = ['user' => $u['username'], 'auth' => $method, 'last' => time()];
        self::$user = null;
        self::audit('login', $method, $u['username']);
        return str_starts_with($next, '/') && !str_starts_with($next, '//') ? $next : '/';
    }

    public static function getUser(string $name): ?array
    {
        $st = self::$db->prepare('SELECT * FROM users WHERE username = ?');
        $st->execute([$name]);
        return $st->fetch() ?: null;
    }

    public static function userCount(): int
    {
        return (int)self::$db->query('SELECT COUNT(*) FROM users')->fetchColumn();
    }

    public static function pwProblem(string $pw): ?string
    {
        return strlen($pw) < 12 ? 'Wachtwoord moet minimaal 12 tekens zijn.' : null;
    }

    public static function createUser(string $u, string $full, string $mail, string $role, string $pw): void
    {
        if (!isset(self::ROLES[$role])) {
            throw new HttpError(400, 'Ongeldige rol');
        }
        self::$db->prepare('INSERT INTO users(username, fullname, email, role, pwhash, active, created_at) VALUES(?,?,?,?,?,1,?)')
            ->execute([$u, $full, $mail, $role, password_hash($pw, PASSWORD_DEFAULT), time()]);
        KeyVault::newUserKey($u, $pw);
    }

    // ------------------------------------------------------------ audit / flash
    public static function audit(string $action, string $detail = '', ?string $user = null): void
    {
        self::$db->prepare('INSERT INTO audit(ts, username, action, detail, ip) VALUES(?,?,?,?,?)')
            ->execute([time(), $user ?? (self::user()['username'] ?? '-'), $action, $detail, $_SERVER['REMOTE_ADDR'] ?? '']);
    }

    public static function flash(string $msg, string $kind = 'ok'): void
    {
        $_SESSION['flash'][] = [$kind, $msg];
    }

    // ------------------------------------------------------------ views
    public static function view(string $name, array $vars = [], int $code = 200): never
    {
        http_response_code($code);
        $flashes = $_SESSION['flash'] ?? [];
        unset($_SESSION['flash']);
        $user = self::user();
        $s = self::settings();
        $csrf = self::csrf();
        extract($vars, EXTR_SKIP);
        ob_start();
        require __DIR__ . "/../views/$name.php";
        $content = ob_get_clean();
        require __DIR__ . '/../views/layout.php';
        exit;
    }

    public static function json(mixed $data, int $code = 200): never
    {
        http_response_code($code);
        header('Content-Type: application/json');
        echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
        exit;
    }

    public static function download(string $body, string $filename, string $mime): never
    {
        header('Content-Type: ' . $mime);
        header('Content-Disposition: attachment; filename="' . preg_replace('/[^A-Za-z0-9._-]/', '_', $filename) . '"');
        header('Content-Length: ' . strlen($body));
        echo $body;
        exit;
    }

    // ------------------------------------------------------------ diensten
    public static function stepCa(): StepCa
    {
        return new StepCa(getenv('CA_URL') ?: 'https://rzpki-ca:9000', self::$data . '/public/root.crt.pem',
            self::$data . '/provisioners');
    }

    public static function agent(): Agent
    {
        return new Agent(getenv('AGENT_SOCKET') ?: '/run/rzpki/agent.sock');
    }

    public static function publishBase(): string
    {
        return 'http://' . self::setting('fqdn');
    }
}

final class HttpError extends \Exception
{
    public function __construct(public int $status, string $msg)
    {
        parent::__construct($msg);
    }
}

final class Redirect extends \Exception
{
    public function __construct(public string $to)
    {
        parent::__construct($to);
    }
}

function e(?string $s): string
{
    return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function fmt_ts(?int $ts, bool $time = true): string
{
    if (!$ts) {
        return '—';
    }
    $d = new \DateTime('@' . $ts);
    $d->setTimezone(new \DateTimeZone(getenv('TZ') ?: 'Europe/Amsterdam'));
    return $d->format($time ? 'd-m-Y H:i' : 'd-m-Y');
}

function days_left(?int $ts): ?int
{
    return $ts ? (int)floor(($ts - time()) / 86400) : null;
}
