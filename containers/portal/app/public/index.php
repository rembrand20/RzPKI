<?php
declare(strict_types=1);

namespace RzPKI;

require __DIR__ . '/../src/App.php';
require __DIR__ . '/../src/Agent.php';
require __DIR__ . '/../src/StepCa.php';
require __DIR__ . '/../src/Crypto.php';
require __DIR__ . '/../src/Services.php';
require __DIR__ . '/../src/Bundle.php';
require __DIR__ . '/../src/Brand.php';
require __DIR__ . '/../src/Qr.php';
require __DIR__ . '/../src/Mfa.php';
require __DIR__ . '/../src/KeyVault.php';
require __DIR__ . '/../src/Templates.php';
require __DIR__ . '/../src/Mailer.php';
require __DIR__ . '/../src/Ops.php';
require __DIR__ . '/../src/Network.php';
require __DIR__ . '/../src/Monitor.php';
require __DIR__ . '/../src/Preview.php';
require __DIR__ . '/../src/Deployments.php';
require __DIR__ . '/../src/Cas.php';
require __DIR__ . '/../src/Pushover.php';
require __DIR__ . '/../src/Ssh.php';
require __DIR__ . '/../src/Shamir.php';
require __DIR__ . '/../views/_ui.php';

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$path = rtrim(parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/', '/') ?: '/';
$isApi = str_starts_with($path, '/api/');

function post(string $k, string $def = ''): string
{
    $v = $_POST[$k] ?? $def;
    return is_string($v) ? trim($v) : $def;
}

function redirect(string $to): never
{
    header('Location: ' . $to, true, 303);
    exit;
}

/** Routes: [methode, regex, handler] */
$routes = [];
function route(string $m, string $pattern, callable $h): void
{
    global $routes;
    $routes[] = [$m, '#^' . $pattern . '$#', $h];
}

// ====================================================================== publiek
$publicFiles = [
    '/ca/root.crt' => ['root.crt', 'application/pkix-cert'],
    '/ca/root.pem' => ['root.crt.pem', 'application/x-pem-file'],
    '/ca/intermediate.crt' => ['intermediate.crt', 'application/pkix-cert'],
    '/ca/intermediate.pem' => ['intermediate.crt.pem', 'application/x-pem-file'],
    '/ca/chain.pem' => ['chain.pem', 'application/x-pem-file'],
    '/crl/root.crl' => ['root.crl', 'application/pkix-crl'],
    '/ca/root-vorige.crt' => ['root-vorige.crt', 'application/pkix-cert'],
    '/ca/root-vorige.pem' => ['root-vorige.crt.pem', 'application/x-pem-file'],
];
// CRL van een vervangende root (root-g2.crl, …); de CRL van de vorige root blijft op zijn eigen adres staan
route('GET', '/crl/(root-g[0-9]{1,3}\.crl)', function (string $name) {
    $c = Pki::publicFile($name);
    if ($c === null) {
        throw new HttpError(404, 'Nog niet beschikbaar');
    }
    header('Cache-Control: public, max-age=3600');
    App::download($c, $name, 'application/pkix-crl');
});
foreach ($publicFiles as $p => [$file, $mime]) {
    route('GET', preg_quote($p), function () use ($file, $mime, $p) {
        $c = Pki::publicFile($file);
        if ($c === null) {
            throw new HttpError(404, 'Nog niet beschikbaar');
        }
        header('Cache-Control: public, max-age=3600');
        App::download($c, basename($p), $mime);
    });
}
// Root installeren: werkt ook via http (onder /ca/), zodat een nieuw apparaat de pagina kan openen.
function trust_root_info(): ?array
{
    $pem = Pki::publicFile('root.crt.pem');
    if (!$pem || !($x = openssl_x509_parse($pem))) {
        return null;
    }
    return ['cn' => $x['subject']['CN'] ?? '', 'not_after' => $x['validTo_time_t'],
        'sha256' => implode(':', str_split(strtoupper((string)openssl_x509_fingerprint($pem, 'sha256')), 2)), 'pem' => $pem];
}
route('GET', '/ca', function () {
    App::view('trust', ['root' => trust_root_info()]);
});
route('GET', '/trust', fn() => redirect('/ca'));
route('GET', '/ca/root\.mobileconfig', function () {
    $r = trust_root_info() ?? throw new HttpError(404, 'Nog niet beschikbaar');
    $der = base64_encode((string)Pki::publicFile('root.crt'));
    $uuid = fn(string $seed) => vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(substr(hash('sha256', $seed), 0, 32), 4));
    $id = 'lan.rzpki.' . preg_replace('/[^a-z0-9.-]/', '', strtolower(App::setting('fqdn')));
    $name = htmlspecialchars($r['cn'], ENT_XML1);
    $org = htmlspecialchars(App::setting('org') ?: Brand::NAME, ENT_XML1);
    $xml = <<<XML
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key><string>root.crt</string>
      <key>PayloadContent</key><data>$der</data>
      <key>PayloadDescription</key><string>Root CA van $org</string>
      <key>PayloadDisplayName</key><string>$name</string>
      <key>PayloadIdentifier</key><string>$id.root</string>
      <key>PayloadType</key><string>com.apple.security.root</string>
      <key>PayloadUUID</key><string>{$uuid('cert' . $r['sha256'])}</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key><string>Installeert de root CA van $org, zodat certificaten van deze PKI vertrouwd worden.</string>
  <key>PayloadDisplayName</key><string>$name</string>
  <key>PayloadIdentifier</key><string>$id</string>
  <key>PayloadOrganization</key><string>$org</string>
  <key>PayloadRemovalDisallowed</key><false/>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>{$uuid('profile' . $r['sha256'])}</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
XML;
    header('Cache-Control: public, max-age=3600');
    App::download($xml, Bundle::safeName($r['cn']) . '.mobileconfig', 'application/x-apple-aspen-config');
});
route('GET', '/crl/ica(?:-([a-z][a-z0-9]{1,15}))?\.crl', function (string $slug = '') {
    $c = Pki::icaCrl($slug);
    if ($c === null) {
        throw new HttpError(404, 'CRL niet beschikbaar');
    }
    header('Cache-Control: public, max-age=3600');
    App::download($c, $slug === '' ? 'ica.crl' : "ica-$slug.crl", 'application/pkix-crl');
});
// certificaten van de extra intermediates
route('GET', '/ca/intermediate-([a-z][a-z0-9]{1,15})\.(crt|pem)', function (string $slug, string $ext) {
    $c = Pki::publicFile("intermediate-$slug." . ($ext === 'crt' ? 'crt' : 'crt.pem'));
    if ($c === null) {
        throw new HttpError(404, 'Onbekend intermediate');
    }
    header('Cache-Control: public, max-age=3600');
    App::download($c, "intermediate-$slug.$ext", $ext === 'crt' ? 'application/pkix-cert' : 'application/x-pem-file');
});
route('GET', '/healthz', fn() => App::json(['ok' => (int)App::$db->query('SELECT 1')->fetchColumn() === 1]));

// ====================================================================== eerste setup & login
route('GET', '/setup', function () {
    if (App::userCount() > 0) {
        redirect('/');
    }
    App::view('setup');
});
route('POST', '/setup', function () {
    App::checkCsrf();
    if (App::userCount() > 0) {
        redirect('/');
    }
    $u = strtolower(post('username'));
    if (!preg_match('/^[a-z0-9._-]{3,32}$/', $u)) {
        App::flash('Gebruikersnaam: 3-32 tekens (a-z 0-9 . _ -)', 'err');
    } elseif (post('password') !== post('password2')) {
        App::flash('Wachtwoorden komen niet overeen', 'err');
    } elseif ($p = App::pwProblem(post('password'))) {
        App::flash($p, 'err');
    } else {
        App::createUser($u, post('fullname'), post('email'), 'admin', post('password'));
        session_regenerate_id(true);
        $_SESSION['user'] = $u;
        App::audit('setup_admin_created', '', $u);
        if (Mfa::required(App::getUser($u))) {
            App::flash('Beheerder aangemaakt. Stel eerst tweestapsverificatie in (verplicht voor beheerders); daarna de PKI-instellingen.');
            redirect('/account');
        }
        App::flash('Beheerder aangemaakt. Vul nu de PKI-instellingen in.');
        redirect('/settings');
    }
    redirect('/setup');
});
route('GET', '/login', function () {
    if (App::userCount() === 0) {
        redirect('/setup');
    }
    $next = $_GET['next'] ?? '/';
    App::view('login', ['next' => is_string($next) ? $next : '/', 'pkOk' => Mfa::passkeysUsable()]);
});
/** Te veel mislukte pogingen vanaf dit IP (wachtwoord of passkey) in de afgelopen 5 minuten? */
function login_blocked(): bool
{
    $st = App::$db->prepare("SELECT COUNT(*) FROM audit WHERE action = 'login_failed' AND ip = ? AND ts > ?");
    $st->execute([$_SERVER['REMOTE_ADDR'] ?? '', time() - 300]);
    return (int)$st->fetchColumn() >= 8;
}

/** Te veel foute codes voor deze gebruiker in de afgelopen 15 minuten? */
function mfa_blocked(string $user): bool
{
    $st = App::$db->prepare("SELECT COUNT(*) FROM audit WHERE action = 'mfa_failed' AND username = ? AND ts > ?");
    $st->execute([$user, time() - 900]);
    return (int)$st->fetchColumn() >= 6;
}

/** Gebruiker die het wachtwoord goed had en nu de tweede stap moet doen (max. 5 minuten). */
function mfa_pending(): ?array
{
    $p = $_SESSION['mfa_pending'] ?? null;
    if (!$p || time() - $p['ts'] > 300) {
        return null;
    }
    $u = App::getUser($p['user']);
    return ($u && $u['active']) ? $u : null;
}

route('POST', '/login', function () {
    App::checkCsrf();
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    // Per IP tellen (via de audit-log), niet per sessie: een sessiecookie kan een aanvaller gewoon weggooien.
    if (login_blocked()) {
        App::flash('Te veel mislukte pogingen, wacht 5 minuten.', 'err');
        redirect('/login');
    }
    $u = App::getUser(strtolower(post('username')));
    if (!$u || !$u['active'] || !password_verify(post('password'), $u['pwhash'])) {
        App::audit('login_failed', $ip, mb_substr(post('username'), 0, 32));
        App::flash('Onjuiste gebruikersnaam of wachtwoord', 'err');
        redirect('/login');
    }
    KeyVault::ensureUserKey($u['username'], post('password')); // persoonlijk sleutelslot voor de sleutelkluis
    if (Mfa::enabled($u['username'])) {
        session_regenerate_id(true);
        $_SESSION = ['mfa_pending' => ['user' => $u['username'], 'ts' => time(), 'next' => post('next', '/')], 'last' => time()];
        redirect('/login/2fa');
    }
    redirect(App::login($u, 'wachtwoord', post('next', '/')));
});
route('GET', '/login/2fa', function () {
    $u = mfa_pending() ?? throw new Redirect('/login');
    if (mfa_blocked($u['username'])) {
        unset($_SESSION['mfa_pending']);
        App::flash('Te veel foute codes. Wacht 15 minuten en log opnieuw in.', 'err');
        redirect('/login');
    }
    App::view('login_2fa', ['mfa' => Mfa::status($u['username']), 'pkOk' => Mfa::passkeysUsable()]);
});
route('POST', '/login/2fa', function () {
    App::checkCsrf();
    $u = mfa_pending();
    if (!$u) {
        App::flash('De inlogpoging is verlopen. Log opnieuw in.', 'err');
        redirect('/login');
    }
    $name = $u['username'];
    if (mfa_blocked($name)) {
        unset($_SESSION['mfa_pending']);
        App::flash('Te veel foute codes. Wacht 15 minuten en log opnieuw in.', 'err');
        redirect('/login');
    }
    $recovery = post('method') === 'recovery';
    $ok = $recovery ? Mfa::useRecoveryCode($name, post('code')) : Mfa::checkTotp($name, post('code'));
    if (!$ok) {
        App::audit('mfa_failed', $recovery ? 'herstelcode' : 'app-code', $name);
        App::flash($recovery ? 'Deze herstelcode klopt niet of is al gebruikt.' : 'Deze code klopt niet. Wacht op een nieuwe code in je app en probeer opnieuw.', 'err');
        redirect('/login/2fa');
    }
    $next = $_SESSION['mfa_pending']['next'] ?? '/';
    $to = App::login($u, $recovery ? 'wachtwoord + herstelcode' : 'wachtwoord + app-code', $next);
    if ($recovery) {
        $left = Mfa::status($name)['codes'];
        App::flash("Ingelogd met een herstelcode. Je hebt er nog $left over." . ($left <= 3 ? ' Maak nieuwe herstelcodes aan op je accountpagina.' : ''), $left <= 3 ? 'warn' : 'ok');
    }
    redirect($to);
});

// ---- passkeys: inloggen (zonder wachtwoord, of als tweede stap) en toevoegen
route('GET', '/webauthn/login', function () {
    $pending = mfa_pending();
    App::json(Mfa::loginOptions($pending['username'] ?? null));
});
route('POST', '/webauthn/login', function () {
    App::checkCsrf();
    if (login_blocked()) {
        App::json(['error' => 'Te veel mislukte pogingen, wacht 5 minuten.'], 429);
    }
    $pending = mfa_pending();
    try {
        $name = Mfa::loginVerify(post('id'), post('clientDataJSON'), post('authenticatorData'), post('signature'),
            $pending['username'] ?? null);
    } catch (HttpError $e) {
        App::audit('login_failed', $_SERVER['REMOTE_ADDR'] ?? '', 'passkey');
        App::json(['error' => $e->getMessage()], $e->status);
    }
    $u = App::getUser($name);
    if (!$u || !$u['active']) {
        App::json(['error' => 'Dit account is uitgeschakeld.'], 403);
    }
    $next = $pending ? ($_SESSION['mfa_pending']['next'] ?? '/') : post('next', '/');
    App::json(['ok' => true, 'next' => App::login($u, $pending ? 'wachtwoord + passkey' : 'passkey', $next)]);
});
route('GET', '/webauthn/register', function () {
    App::$mfaSetupRoute = true;
    $u = App::require();
    App::json(Mfa::registerOptions($u));
});
route('POST', '/webauthn/register', function () {
    App::checkCsrf();
    App::$mfaSetupRoute = true;
    $u = App::require();
    $first = !Mfa::enabled($u['username']);
    try {
        Mfa::registerVerify($u, post('clientDataJSON'), post('attestationObject'), post('name'));
    } catch (HttpError $e) {
        App::json(['error' => $e->getMessage()], $e->status);
    }
    App::audit('passkey_added', mb_substr(post('name'), 0, 64));
    if ($first) {
        $_SESSION['new_codes'] = Mfa::newRecoveryCodes($u['username']);
        App::json(['ok' => true, 'next' => '/account/herstelcodes']);
    }
    App::flash('Passkey toegevoegd. Je kunt er nu mee inloggen.');
    App::json(['ok' => true, 'next' => '/account']);
});

route('GET', '/logout', function () {
    session_destroy();
    redirect('/login');
});
route('GET', '/account', function () {
    App::$mfaSetupRoute = true;
    $u = App::require();
    $pending = $_SESSION['totp_pending'] ?? null;
    App::view('account', [
        'mfa' => Mfa::status($u['username']),
        'mfaRequired' => Mfa::required($u),
        'passkeys' => Mfa::passkeys($u['username']),
        'pkOk' => Mfa::passkeysUsable(),
        'totpSetup' => $pending ? ['secret' => $pending, 'qr' => Qr::svg(Mfa::totpUri($u['username'], $pending), 5)] : null,
    ]);
});
/** Laatste tweede factor weghalen terwijl 2FA verplicht is? */
function mfa_would_be_empty(array $u, bool $removeTotp, int $removePasskeys): bool
{
    $s = Mfa::status($u['username']);
    $left = ($s['totp'] && !$removeTotp ? 1 : 0) + $s['passkeys'] - $removePasskeys;
    return Mfa::required($u) && $left <= 0;
}
route('POST', '/account/totp/start', function () {
    App::checkCsrf();
    App::$mfaSetupRoute = true;
    App::require();
    $_SESSION['totp_pending'] = Mfa::newTotpSecret();
    redirect('/account#totp');
});
route('POST', '/account/totp/cancel', function () {
    App::checkCsrf();
    App::$mfaSetupRoute = true;
    App::require();
    unset($_SESSION['totp_pending']);
    redirect('/account');
});
route('POST', '/account/totp/enable', function () {
    App::checkCsrf();
    App::$mfaSetupRoute = true;
    $u = App::require();
    $secret = $_SESSION['totp_pending'] ?? '';
    $step = $secret !== '' ? Mfa::totpStep($secret, post('code')) : null;
    if ($step === null) {
        App::flash('De code klopt niet. Controleer of de tijd op je telefoon klopt en probeer de volgende code.', 'err');
        redirect('/account#totp');
    }
    $first = !Mfa::enabled($u['username']);
    Mfa::enableTotp($u['username'], $secret, $step);
    unset($_SESSION['totp_pending']);
    App::audit('totp_enabled');
    if ($first) {
        $_SESSION['new_codes'] = Mfa::newRecoveryCodes($u['username']);
        redirect('/account/herstelcodes');
    }
    App::flash('Authenticator-app gekoppeld.');
    redirect('/account');
});
route('POST', '/account/totp/disable', function () {
    App::checkCsrf();
    App::$mfaSetupRoute = true;
    $u = App::require();
    if (!password_verify(post('password'), $u['pwhash'])) {
        App::flash('Wachtwoord klopt niet', 'err');
    } elseif (mfa_would_be_empty($u, true, 0)) {
        App::flash('Tweestapsverificatie is verplicht voor je account. Voeg eerst een passkey toe voor je de app ontkoppelt.', 'err');
    } else {
        Mfa::disableTotp($u['username']);
        App::audit('totp_disabled');
        App::flash('Authenticator-app ontkoppeld.');
    }
    redirect('/account');
});
route('POST', '/account/passkey/(\d+)/delete', function (string $id) {
    App::checkCsrf();
    App::$mfaSetupRoute = true;
    $u = App::require();
    if (!password_verify(post('password'), $u['pwhash'])) {
        App::flash('Wachtwoord klopt niet', 'err');
    } elseif (mfa_would_be_empty($u, false, 1)) {
        App::flash('Tweestapsverificatie is verplicht voor je account. Koppel eerst de authenticator-app of een andere passkey.', 'err');
    } elseif (Mfa::deletePasskey($u['username'], (int)$id)) {
        App::audit('passkey_removed', $id);
        App::flash('Passkey verwijderd. Verwijder hem ook uit je wachtwoordmanager of sleutelhanger.');
    }
    redirect('/account');
});
route('POST', '/account/codes', function () {
    App::checkCsrf();
    App::$mfaSetupRoute = true;
    $u = App::require();
    if (!Mfa::enabled($u['username'])) {
        redirect('/account');
    }
    if (!password_verify(post('password'), $u['pwhash'])) {
        App::flash('Wachtwoord klopt niet', 'err');
        redirect('/account');
    }
    $_SESSION['new_codes'] = Mfa::newRecoveryCodes($u['username']);
    App::audit('recovery_codes_renewed');
    redirect('/account/herstelcodes');
});
route('GET', '/account/herstelcodes', function () {
    App::$mfaSetupRoute = true;
    App::require();
    $codes = $_SESSION['new_codes'] ?? null;
    unset($_SESSION['new_codes']);
    if (!$codes) {
        redirect('/account');
    }
    header('Cache-Control: no-store');
    App::view('recovery_codes', ['codes' => $codes]);
});
route('POST', '/account', function () {
    App::checkCsrf();
    App::$mfaSetupRoute = true;
    $u = App::require();
    if (!password_verify(post('current'), $u['pwhash'])) {
        App::flash('Huidig wachtwoord klopt niet', 'err');
    } elseif (post('new') !== post('new2')) {
        App::flash('Nieuwe wachtwoorden komen niet overeen', 'err');
    } elseif ($p = App::pwProblem(post('new'))) {
        App::flash($p, 'err');
    } else {
        App::$db->prepare('UPDATE users SET pwhash = ? WHERE username = ?')
            ->execute([password_hash(post('new'), PASSWORD_DEFAULT), $u['username']]);
        KeyVault::changeUserPassword($u['username'], post('current'), post('new'));
        App::audit('password_changed');
        App::flash('Wachtwoord gewijzigd');
    }
    redirect('/account');
});

// ====================================================================== dashboard
route('GET', '/', function () {
    $u = App::require();
    $certs = App::setting('ica_installed') === '1' ? Certs::all() : [];
    $valid = array_filter($certs, fn($c) => $c['status'] === 'valid');
    $warn = Templates::warnBySerial();
    $expiring = array_filter($valid, fn($c) => $c['not_after'] - time() < ($warn[$c['serial_hex']] ?? 30) * 86400 && !Monitor::renewed($c, $certs));
    usort($expiring, fn($a, $b) => $a['not_after'] <=> $b['not_after']);
    App::view('dashboard', [
        'stats' => ['valid' => count($valid), 'expiring' => count($expiring),
            'pending' => count(Requests::list(null, 'pending')),
            'revoked' => count(array_filter($certs, fn($c) => $c['status'] === 'revoked'))],
        'expiring' => array_slice($expiring, 0, 10), 'recent' => array_slice($certs, 0, 8),
        'mine' => Requests::list($u['username'], null, 6), 'crl' => Pki::rootCrlInfo(),
        'mon' => $u['role'] === 'admin' ? Monitor::status() : null,
    ]);
});

// ====================================================================== instellingen & PKI-beheer
const SETTING_FIELDS = [
    'fqdn' => ['FQDN van deze server', 'pki', '/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/'],
    'portal_sans' => ['Extra namen portal-certificaat (optioneel)', 'none', '/^[A-Za-z0-9.:*@, \-]{0,600}$/'],
    'org' => ['Organisatie', 'root', '/^[A-Za-z0-9 .()_-]{1,64}$/'],
    'country' => ['Landcode', 'root', '/^[A-Z]{2}$/'],
    'root_cn' => ['Naam root CA', 'root', '/^[A-Za-z0-9 .()_-]{1,64}$/'],
    'root_days' => ['Geldigheid root (dagen)', 'root', '/^\d{3,5}$/'],
    'root_key' => ['Sleutel root', 'root', '/^(rsa4096|ec384)$/'],
    'root_crl_days' => ['Geldigheid root-CRL (dagen)', 'none', '/^\d{1,3}$/'],
    'name_constraints' => ['Name constraints (optioneel)', 'ica', '/^[A-Za-z0-9.,:;\/_-]*$/'],
    'ica_cn' => ['Naam intermediate CA', 'ica', '/^[A-Za-z0-9 .()_-]{1,64}$/'],
    'ica_days' => ['Geldigheid intermediate (dagen)', 'ica', '/^\d{2,5}$/'],
    'ica_key' => ['Sleutel intermediate', 'ica', '/^(rsa3072|rsa4096|ec256|ec384)$/'],
    'acme_days' => ['ACME-certificaten (dagen)', 'ica', '/^\d{1,3}$/'],
    'web_days' => ['Webcertificaten (dagen)', 'ica', '/^\d{1,4}$/'],
    'client_days' => ['Clientcertificaten (dagen)', 'ica', '/^\d{1,4}$/'],
    'code_days' => ['Code signing (dagen)', 'ica', '/^\d{1,4}$/'],
];
route('GET', '/settings', function () {
    App::require('admin');
    $old = $_SESSION['settings_old'] ?? [];
    unset($_SESSION['settings_old']);
    $mt = $_SESSION['mail_test'] ?? null;
    $ht = $_SESSION['ha_test'] ?? null;
    $pt = $_SESSION['push_test'] ?? null;
    unset($_SESSION['mail_test'], $_SESSION['ha_test'], $_SESSION['push_test']);
    $ml = App::$db->query("SELECT ts, username, action, detail FROM audit WHERE action IN ('mail_sent', 'mail_failed', 'mail_test') ORDER BY id DESC LIMIT 15")->fetchAll();
    App::view('settings', ['fields' => SETTING_FIELDS, 'old' => $old, 'mailTest' => $mt, 'mailLog' => $ml, 'haTest' => $ht, 'pushTest' => $pt]);
});
// Pushover testen met de waarden uit het formulier (leeg = opgeslagen waarde), zonder iets op te slaan.
route('POST', '/settings/pushtest', function () {
    $me = App::require('admin');
    App::checkCsrf();
    $saved = Pushover::config();
    $c = ['token' => trim((string)($_POST['po_token'] ?? '')) ?: $saved['token'], 'user' => trim((string)($_POST['po_user'] ?? '')) ?: $saved['user'],
        'device' => post('po_device')];
    $res = ['ok' => false, 'error' => '', 'at' => time()];
    try {
        if ($c['device'] !== '' && !preg_match('/^[A-Za-z0-9_,-]{1,100}$/', $c['device'])) {
            throw new \RuntimeException('Apparaatnaam: alleen letters, cijfers, - en _.');
        }
        $id = Pushover::send($c, 'Testmelding', "Hallo {$me['username']}, dit is een testmelding. Komt hij binnen, dan werkt Pushover.\n"
            . Mailer::link('/settings#pushover'));
        $res['ok'] = true;
        App::audit('push_test', "OK ($id)");
    } catch (\Throwable $e) {
        $res['error'] = $e->getMessage();
        App::audit('push_test', 'MISLUKT: ' . $res['error']);
    }
    $_SESSION['push_test'] = $res;
    $_SESSION['settings_old'] = ['po_device' => $c['device']];
    redirect('/settings#pushover');
});
// Home Assistant testen met de waarden uit het formulier, zonder iets op te slaan.
route('POST', '/settings/hatest', function () {
    App::require('admin');
    App::checkCsrf();
    $old = ['ha_url' => substr(rtrim(post('ha_url'), '/'), 0, 300), 'ha_verify' => isset($_POST['ha_verify']) ? '1' : '0',
        'ha_enabled' => isset($_POST['ha_enabled']) ? '1' : '0'];
    $tk = trim((string)($_POST['ha_token'] ?? ''));
    $c = ['url' => $old['ha_url'], 'token' => $tk !== '' ? $tk : App::unseal(App::setting('ha_token')), 'verify' => $old['ha_verify'] === '1'];
    $res = ['ok' => false, 'error' => '', 'sensors' => [], 'at' => time()];
    try {
        if (!preg_match('#^https?://[A-Za-z0-9.\[\]:_-]{1,255}(/[A-Za-z0-9._~/-]*)?$#', $c['url'])) {
            throw new \RuntimeException('Vul een geldig adres in, zoals http://homeassistant.thuis.lan:8123');
        }
        $res['sensors'] = array_keys(Monitor::haPush($c));
        $res['ok'] = true;
        App::audit('ha_test', 'OK: ' . $c['url']);
    } catch (\Throwable $e) {
        $res['error'] = $e->getMessage();
        if (str_contains($res['error'], 'certificate') || str_contains($res['error'], 'SSL')) {
            $res['error'] .= ' Tip: geef Home Assistant een certificaat van deze PKI (met de juiste naam), of zet de certificaatcontrole uit.';
        }
        App::audit('ha_test', 'MISLUKT: ' . $c['url'] . ': ' . $res['error']);
    }
    $_SESSION['ha_test'] = $res;
    $_SESSION['settings_old'] = $old;
    redirect('/settings#ha');
});
// Testmail met de waarden uit het formulier, zonder iets op te slaan.
route('POST', '/settings/mailtest', function () {
    $me = App::require('admin');
    App::checkCsrf();
    $old = [];
    foreach (['smtp_host', 'smtp_port', 'smtp_security', 'smtp_user', 'smtp_from', 'smtp_from_name', 'mail_test_to'] as $k) {
        $old[$k] = substr(post($k), 0, 300);
    }
    $old['smtp_verify'] = isset($_POST['smtp_verify']) ? '1' : '0';
    $pw = (string)($_POST['smtp_pass'] ?? '');
    $c = ['host' => $old['smtp_host'], 'port' => (int)$old['smtp_port'],
        'security' => isset(Mailer::SECURITY[$old['smtp_security']]) ? $old['smtp_security'] : 'starttls',
        'user' => $old['smtp_user'], 'pass' => $pw !== '' ? $pw : (isset($_POST['smtp_pass_clear']) ? '' : App::unseal(App::setting('smtp_pass'))),
        'from' => $old['smtp_from'], 'from_name' => str_replace(["\r", "\n"], '', $old['smtp_from_name']), 'verify' => $old['smtp_verify'] === '1'];
    $to = $old['mail_test_to'] !== '' ? $old['mail_test_to'] : (string)($me['email'] ?? '');
    $res = ['to' => $to, 'at' => time(), 'ok' => false, 'reply' => '', 'error' => '', 'hint' => '', 'log' => [],
        'saved' => $c['host'] === App::setting('smtp_host') && (string)$c['port'] === App::setting('smtp_port')
            && $c['security'] === App::setting('smtp_security') && $c['user'] === App::setting('smtp_user')
            && $c['from'] === App::setting('smtp_from') && $old['smtp_verify'] === App::setting('smtp_verify') && $pw === ''];
    try {
        if ($c['host'] !== '' && !preg_match('/^[A-Za-z0-9.-]{1,253}$|^\[[0-9a-fA-F:.]+\]$/', $c['host'])) {
            throw new \RuntimeException('SMTP-server: alleen een hostnaam of IP-adres');
        }
        if ($c['port'] < 1 || $c['port'] > 65535) {
            throw new \RuntimeException('SMTP-poort: 1 tot 65535');
        }
        if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
            throw new \RuntimeException('geen geldig ontvangeradres (vul er een in, of zet een e-mailadres bij Mijn account)');
        }
        $res['reply'] = Mailer::send([$to], 'Testmail van ' . Brand::NAME,
            "Hallo {$me['username']},\n\nDit is een testmail van " . Brand::NAME . ".\nServer: $c[host]:$c[port] (" . Mailer::SECURITY[$c['security']] . ")\n\nKomt deze aan, dan werken de mailinstellingen.", $c);
        $res['ok'] = true;
        App::audit('mail_test', "→ $to via $c[host]:$c[port]: " . $res['reply']);
    } catch (\Throwable $e) {
        $res['error'] = $e->getMessage();
        $res['hint'] = Mailer::hint($res['error'], $c);
        App::audit('mail_test', "→ $to via $c[host]:$c[port] MISLUKT: " . $res['error']);
    }
    $res['log'] = array_slice(Mailer::$log, 0, 200);
    $_SESSION['mail_test'] = $res;
    $_SESSION['settings_old'] = $old;
    redirect('/settings#mail');
});
route('POST', '/settings', function () {
    App::checkCsrf();
    App::require('admin');
    $s = App::settings();
    $new = [];
    $errors = [];
    foreach (SETTING_FIELDS as $k => [$label, $lock, $re]) {
        if (!array_key_exists($k, $_POST)) {
            continue;
        }
        $v = post($k);
        if ($k === 'country') {
            $v = strtoupper($v);
        }
        if ($k === 'fqdn') {
            $v = strtolower($v);
        }
        $locked = ($lock === 'root' && $s['root_installed'] === '1') || ($lock === 'ica' && $s['ica_installed'] === '1')
            || ($lock === 'pki' && $s['root_installed'] === '1');
        if ($locked && $v !== $s[$k]) {
            $errors[] = "$label kan niet meer gewijzigd worden na installatie.";
            continue;
        }
        if (!preg_match($re, $v)) {
            $errors[] = "Ongeldige waarde voor: $label";
            continue;
        }
        $new[$k] = $v;
    }
    if ((int)($new['ica_days'] ?? $s['ica_days']) >= (int)($new['root_days'] ?? $s['root_days'])) {
        $errors[] = 'De intermediate moet korter geldig zijn dan de root.';
    }
    foreach (['acme_days', 'web_days', 'client_days', 'code_days'] as $k) {
        if ((int)($new[$k] ?? $s[$k]) >= (int)($new['ica_days'] ?? $s['ica_days'])) {
            $errors[] = 'Certificaten moeten korter geldig zijn dan de intermediate.';
            break;
        }
    }
    $new['allow_self_approve'] = isset($_POST['allow_self_approve']) ? '1' : '0';
    if (isset($new['portal_sans'])) {
        try {
            $ps = Pki::portalSans($new['portal_sans'], $new['fqdn'] ?? $s['fqdn']);
            $new['portal_sans'] = implode(', ', array_merge(array_slice($ps['dns'], 1), $ps['ip']));
            $nc = $s['ica_installed'] === '1' ? $s['ica_pem'] : '';
            if ($nc !== '' && ($bad = Crypto::nameConstraintViolations($nc, $ps))) {
                $errors[] = 'Buiten de name constraints van de intermediate (browsers weigeren dit): ' . implode(', ', $bad);
            }
        } catch (HttpError $e) {
            $errors[] = 'Extra namen portal-certificaat: ' . $e->getMessage();
        }
    }
    $new['mfa_admins'] = isset($_POST['mfa_admins']) ? '1' : '0';
    $new['mfa_all'] = isset($_POST['mfa_all']) ? '1' : '0';
    if (array_key_exists('smtp_host', $_POST)) {
        $host = post('smtp_host');
        if ($host !== '' && !preg_match('/^[A-Za-z0-9.-]{1,253}$|^\[[0-9a-fA-F:.]+\]$/', $host)) {
            $errors[] = 'SMTP-server: alleen een hostnaam of IP-adres.';
        }
        $port = post('smtp_port');
        if (!preg_match('/^\d{1,5}$/', $port) || (int)$port < 1 || (int)$port > 65535) {
            $errors[] = 'SMTP-poort: 1 tot 65535.';
        }
        $from = post('smtp_from');
        if ($from !== '' && !filter_var($from, FILTER_VALIDATE_EMAIL)) {
            $errors[] = 'Afzender: geen geldig e-mailadres.';
        }
        if ($host !== '' && $from === '') {
            $errors[] = 'Vul een afzender in voor de mail.';
        }
        $sec = post('smtp_security');
        $new += ['smtp_host' => $host, 'smtp_port' => $port, 'smtp_from' => $from,
            'smtp_security' => isset(Mailer::SECURITY[$sec]) ? $sec : 'starttls',
            'smtp_user' => substr(post('smtp_user'), 0, 190), 'smtp_from_name' => substr(str_replace(["\r", "\n"], '', post('smtp_from_name')), 0, 80),
            'smtp_verify' => isset($_POST['smtp_verify']) ? '1' : '0'];
        $pw = (string)($_POST['smtp_pass'] ?? '');
        if (isset($_POST['smtp_pass_clear'])) {
            $new['smtp_pass'] = '';
        } elseif ($pw !== '') {
            $new['smtp_pass'] = App::seal($pw);
        }
        foreach (Mailer::NOTIFY as $k => $_) {
            $new[$k] = isset($_POST[$k]) ? '1' : '0';
        }
    }
    if (array_key_exists('po_user', $_POST)) {
        foreach (['po_token' => 'API-token', 'po_user' => 'Gebruikerssleutel'] as $k => $l) {
            $v = trim((string)($_POST[$k] ?? ''));
            if (isset($_POST[$k . '_clear'])) {
                $new[$k] = '';
            } elseif ($v !== '') {
                if (!preg_match(Pushover::KEY_RE, $v)) {
                    $errors[] = "Pushover: $l is 30 letters en cijfers.";
                } else {
                    $new[$k] = App::seal($v);
                }
            }
        }
        $dev = post('po_device');
        if ($dev !== '' && !preg_match('/^[A-Za-z0-9_,-]{1,100}$/', $dev)) {
            $errors[] = 'Pushover: apparaatnaam alleen letters, cijfers, - en _ (meerdere met komma).';
        }
        $new['po_device'] = $dev;
        foreach (Pushover::KINDS as $k => $_) {
            $new['po_' . $k] = isset($_POST['po_' . $k]) ? '1' : '0';
        }
    }
    if (array_key_exists('ha_url', $_POST)) {
        $url = rtrim(post('ha_url'), '/');
        if ($url !== '' && !preg_match('#^https?://[A-Za-z0-9.\[\]:_-]{1,255}(/[A-Za-z0-9._~/-]*)?$#', $url)) {
            $errors[] = 'Home Assistant: gebruik een adres zoals http://homeassistant.thuis.lan:8123 of https://ha.thuis.lan.';
        }
        $new['ha_url'] = $url;
        $new['ha_enabled'] = isset($_POST['ha_enabled']) ? '1' : '0';
        $new['ha_verify'] = isset($_POST['ha_verify']) ? '1' : '0';
        $tk = trim((string)($_POST['ha_token'] ?? ''));
        if (isset($_POST['ha_token_clear'])) {
            $new['ha_token'] = '';
        } elseif ($tk !== '') {
            $new['ha_token'] = App::seal($tk);
        }
        if ($new['ha_enabled'] === '1' && ($url === '' || ($tk === '' && App::setting('ha_token') === '' ) || isset($_POST['ha_token_clear']))) {
            $errors[] = 'Home Assistant: vul het adres en een token in om de koppeling aan te zetten.';
        }
    }
    if ($errors) {
        foreach ($errors as $e) {
            App::flash($e, 'err');
        }
        App::flash('Er is niets opgeslagen. Je invoer staat nog in het formulier; pas de fout aan en sla opnieuw op.', 'err');
        $old = [];
        foreach (array_merge(array_keys(SETTING_FIELDS), ['smtp_host', 'smtp_port', 'smtp_security', 'smtp_user', 'smtp_from', 'smtp_from_name', 'ha_url', 'po_device']) as $k) {
            if (isset($_POST[$k]) && is_string($_POST[$k])) {
                $old[$k] = substr($_POST[$k], 0, 300);
            }
        }
        $_SESSION['settings_old'] = $old;
        redirect('/settings');
    }
    $portalChanged = isset($new['portal_sans']) && $new['portal_sans'] !== $s['portal_sans'];
    App::saveSettings($new);
    $logged = $new;
    unset($logged['smtp_pass'], $logged['ha_token'], $logged['po_token'], $logged['po_user']);
    App::audit('settings_saved', json_encode($logged));
    App::flash('Instellingen opgeslagen');
    if ($portalChanged && $s['ica_installed'] === '1') {
        try {
            Pki::issuePortalCert();
            App::flash('Nieuw portal-certificaat uitgegeven voor: ' . implode(', ', Crypto::flatSans(Pki::portalSans()))
                . '. Ververs de pagina als je browser nog het oude certificaat toont.');
        } catch (\Throwable $e) {
            App::flash('Instellingen staan opgeslagen, maar het portal-certificaat kon niet opnieuw worden uitgegeven: '
                . $e->getMessage() . ' Probeer het later via PKI → Portal-certificaat vernieuwen (de intermediate CA moet draaien).', 'err');
        }
    }
    redirect(($_POST['go'] ?? '') === 'pki' ? '/pki' : '/settings');
});
route('GET', '/pki', function () {
    App::require('admin');
    $gen = max(1, (int)App::setting('root_gen'));
    App::view('pki', ['st' => App::agent()->status(), 'crl' => Pki::rootCrlInfo(), 'kv' => KeyVault::stats(),
        'prevCrl' => $gen > 1 ? Pki::rootCrlInfo($gen - 1) : null]);
});
// ---- root vervangen (passphrase kwijt): oude root archiveren, nieuwe root tekent de bestaande intermediate-sleutel
function root_replace_default_cn(string $cn, int $gen): string
{
    if (preg_match('/^(.*) G(\d+)$/', $cn, $m)) {
        return $m[1] . ' G' . ((int)$m[2] + 1);
    }
    return mb_substr($cn, 0, 60) . ' G' . ($gen + 1);
}
route('GET', '/pki/root/replace', function () {
    $u = App::require('admin');
    $s = App::settings();
    if ($s['root_installed'] !== '1' || $s['ica_installed'] !== '1') {
        redirect('/pki');
    }
    try {
        $bk = App::agent()->call('backup/key', null, 10);
    } catch (\Throwable) {
        $bk = ['fp' => ''];
    }
    $st = App::agent()->status();
    App::view('root_replace', ['s' => $s, 'user' => $u, 'state' => json_decode($s['root_replace'] ?: '{}', true) ?: [],
        'backupKey' => (string)($bk['fp'] ?? ''), 'root' => $st['root'] ?? [], 'crl' => Pki::rootCrlInfo(),
        'cn' => root_replace_default_cn($s['root_cn'], max(1, (int)$s['root_gen']))]);
});
route('POST', '/pki/root/replace', function () {
    App::checkCsrf();
    $u = App::require('admin');
    Ops::confirm($u);
    $s = App::settings();
    $state = json_decode($s['root_replace'] ?: '{}', true) ?: [];
    $pass = passphrase(true);
    $cn = trim((string)($_POST['root_cn'] ?? ''));
    if (($state['stage'] ?? '') === '') {
        if (!preg_match('/^[A-Za-z0-9 .()_-]{1,64}$/', $cn)) {
            throw new HttpError(400, 'Ongeldige naam voor de nieuwe root (letters, cijfers, spatie en . ( ) _ -).');
        }
        if (strcasecmp($cn, $s['root_cn']) === 0) {
            throw new HttpError(400, 'Kies een andere naam dan de huidige root, zodat je ze op je apparaten uit elkaar houdt.');
        }
        if (!isset($_POST['understood'])) {
            throw new HttpError(400, 'Bevestig dat je de gevolgen begrijpt.');
        }
    } else {
        $cn = $s['root_cn'];
    }
    @set_time_limit(1200);
    $steps = [];
    try {
        $r = Pki::replaceRoot($pass, $cn, isset($_POST['backup']), vaultKey(), function (string $x) use (&$steps) {
            $steps[] = $x;
        });
    } catch (\Throwable $e) {
        App::audit('root_replace_failed', end($steps) . ': ' . $e->getMessage());
        App::flash('Root vervangen mislukt bij stap "' . end($steps) . '": ' . $e->getMessage()
            . ' Je kunt het opnieuw proberen; wat al gedaan is, wordt overgeslagen.', 'err');
        redirect('/pki/root/replace');
    }
    App::audit('root_replaced', $cn . ($r['backup'] ? " (vangnet {$r['backup']})" : ''));
    App::flash('Nieuwe root CA ' . $cn . ' gemaakt en de intermediate is overgezet. Download nu de nieuwe root-sleutel en controleer hem;'
        . ' daarna wordt de nieuwe root versleuteld en uitgezet.' . ($r['backup'] ? " Vangnet-backup: {$r['backup']}." : ''), 'warn');
    redirect('/pki/root/key');
});
route('POST', '/pki/root/transition/finish', function () {
    App::checkCsrf();
    App::require('admin');
    Pki::finishRootTransition();
    App::flash('Overgang afgerond: het portal stuurt alleen nog de nieuwe keten mee.');
    redirect('/pki');
});
// ---- sleutelkluis: kluissleutel maken (eenmalig tonen), controleren, opnieuw koppelen
route('POST', '/pki/keyvault/new', function () {
    App::checkCsrf();
    App::require('admin');
    $k = KeyVault::vaultNew();
    App::saveSettings(['keyvault_pending_pub' => $k['pub']]);
    App::audit('keyvault_key_new', (string)$k['fingerprint']);
    header('Cache-Control: no-store');
    // De geheime sleutel wordt niet bewaard: alleen nu tonen en downloaden.
    App::view('keyvault_key', ['key' => $k['key'], 'fp' => $k['fingerprint'], 'replace' => KeyVault::vaultActive()]);
});
route('POST', '/pki/keyvault/confirm', function () {
    App::checkCsrf();
    App::require('admin');
    $pending = App::setting('keyvault_pending_pub');
    if ($pending === '') {
        throw new HttpError(409, 'Er staat geen nieuwe kluissleutel klaar. Maak eerst een nieuwe aan.');
    }
    $fp = KeyVault::vaultCheck(kvKey(), $pending);
    $old = KeyVault::vaultActive() ? kvKey('kv_old', false) : '';
    $n = KeyVault::activate($pending, $fp, $old);
    App::audit('keyvault_activated', $fp . ($old !== '' ? " ($n sloten omgezet)" : ''));
    App::flash("Sleutelkluis actief met kluissleutel $fp." . ($old !== '' ? " $n beheerderssloten omgezet naar de nieuwe sleutel." : '')
        . ' Bestaande sleutels krijgen hun beheerdersslot bij de volgende download door de eigenaar.');
    redirect('/pki#sleutelkluis');
});
route('POST', '/pki/keyvault/relink', function () {
    App::checkCsrf();
    App::require('admin');
    $user = post('user');
    [$done, $broken] = KeyVault::relinkUser(kvKey(), $user);
    App::audit('keyvault_relinked', "$user: $done gekoppeld, $broken niet te herstellen");
    App::flash("$done sleutel(s) van $user opnieuw gekoppeld." . ($broken ? " $broken sleutel(s) hadden nog geen beheerdersslot en zijn niet te herstellen." : ''),
        $broken ? 'warn' : 'ok');
    redirect('/pki#sleutelkluis');
});
function passphrase(bool $confirm = false): string
{
    // root-passphrase opgesplitst (Shamir): de delen worden alleen in het geheugen samengevoegd
    $sh = $_POST['passphrase_shares'] ?? '';
    if (!$confirm && is_string($sh) && trim($sh) !== '') {
        $p = Shamir::combine($sh);
        App::audit('root_passphrase_shares', 'set ' . Shamir::setOf($sh) . ' (' . count(Shamir::parse($sh)) . ' delen)');
        return $p;
    }
    $p = $_POST['passphrase'] ?? '';
    if (!is_string($p) || strlen($p) < 12) {
        throw new HttpError(400, 'De root-passphrase moet minimaal 12 tekens zijn.');
    }
    if ($confirm && $p !== ($_POST['passphrase2'] ?? '')) {
        throw new HttpError(400, 'De passphrases komen niet overeen.');
    }
    return $p;
}
/** Root-sleutel (vault-sleutel) uit een upload of geplakte tekst; leeg als niet opgegeven. */
function vaultKey(bool $required = false): string
{
    $k = '';
    $f = $_FILES['vault_key_file'] ?? null;
    if ($f && !empty($f['tmp_name']) && is_uploaded_file($f['tmp_name'])) {
        if ((int)$f['size'] > 8192) {
            throw new HttpError(400, 'Dit is geen Rz//PKI root-sleutel (bestand te groot).');
        }
        $k = (string)file_get_contents($f['tmp_name']);
    } elseif (is_string($_POST['vault_key'] ?? null)) {
        $k = trim($_POST['vault_key']);
    }
    if ($k !== '' && !str_contains($k, '-----BEGIN RZPKI VAULT KEY-----')) {
        throw new HttpError(400, 'Dit is geen Rz//PKI root-sleutel (verwacht een .key-bestand dat begint met "-----BEGIN RZPKI VAULT KEY-----").');
    }
    if ($required && $k === '') {
        throw new HttpError(400, 'Kies het root-sleutelbestand (.key) of plak de inhoud.');
    }
    return $k;
}
route('POST', '/pki/root/install', function () {
    App::checkCsrf();
    App::require('admin');
    if (App::setting('root_installed') === '1') {
        throw new HttpError(409, 'Root is al geïnstalleerd.');
    }
    if (App::setting('fqdn') === App::DEFAULTS['fqdn']) {
        throw new HttpError(400, 'Vul eerst de instellingen in (de FQDN staat nog op het voorbeeld) en sla ze op.');
    }
    if (!isset($_POST['confirm_settings'])) {
        throw new HttpError(400, 'Bevestig dat de instellingen kloppen.');
    }
    Pki::installRoot(passphrase(true));
    App::flash('Root CA aangemaakt. Download nu de root-sleutel en controleer hem; pas daarna wordt de root versleuteld en uitgezet.', 'warn');
    redirect('/pki/root/key');
});
// ---- root-sleutel (vault): eenmalig downloaden en controleren
route('GET', '/pki/root/key', function () {
    App::require('admin');
    $st = App::agent()->status();
    App::view('root_key', ['st' => $st, 'root' => $st['root'] ?? []]);
});
route('GET', '/pki/root/key/download', function () {
    App::require('admin');
    $k = App::agent()->call('root/pending-key');
    App::audit('root_key_downloaded', $k['fingerprint']);
    header('Cache-Control: no-store');
    App::download($k['key'], 'rzpki-root-' . substr(str_replace('-', '', $k['fingerprint']), 0, 8) . '.key', 'application/x-pem-file');
});
route('POST', '/pki/root/newkey', function () {
    App::checkCsrf();
    App::require('admin');
    $r = App::agent()->call('root/newkey', []);
    App::audit('root_key_new', $r['fingerprint']);
    App::flash('Nieuwe root-sleutel gemaakt. De oude sleutel blijft geldig tot je de nieuwe hebt gecontroleerd.', 'warn');
    redirect('/pki/root/key');
});
route('POST', '/pki/root/verify', function () {
    App::checkCsrf();
    App::require('admin');
    try {
        $r = App::agent()->call('root/verify', ['vault_key' => vaultKey(true)]);
    } catch (HttpError | \RuntimeException $e) {
        App::flash('Controle mislukt: ' . $e->getMessage(), 'err');
        redirect('/pki/root/key');
    }
    App::audit('root_key_verified', $r['vault']['fingerprint'] ?? '');
    App::flash('Sleutel gecontroleerd en de root is versleuteld met ML-KEM-1024 + X25519. De root wordt nu uitgezet.');
    $job = App::agent()->call('root/stop', []);
    redirect('/pki/job/' . $job['job']);
});
// ---- root aan/uit (achtergrondtaak met voortgang)
route('POST', '/pki/root/start', function () {
    App::checkCsrf();
    App::require('admin');
    $vi = App::agent()->status()['root']['vault'] ?? [];
    $legacy = !empty($vi['legacy']) && empty($vi['vault']);
    $job = App::agent()->call('root/start', ['vault_key' => $legacy ? '' : vaultKey(true)]);
    App::audit('root_start', $legacy ? 'migratie naar versleutelde root' : '');
    redirect('/pki/job/' . $job['job'] . ($legacy ? '?next=/pki/root/key' : ''));
});
route('POST', '/pki/root/stop', function () {
    App::checkCsrf();
    App::require('admin');
    $job = App::agent()->call('root/stop', []);
    App::audit('root_stop');
    redirect('/pki/job/' . $job['job']);
});
route('GET', '/pki/job/([0-9a-f]{16})', function (string $id) {
    App::require('admin');
    $next = $_GET['next'] ?? '/pki';
    App::view('job', ['id' => $id, 'next' => preg_match('#^/pki(/[a-z/]*)?$#', $next) ? $next : '/pki']);
});
route('GET', '/pki/job/([0-9a-f]{16})/status', function (string $id) {
    App::require('admin');
    try {
        App::json(App::agent()->call('jobs/' . $id, null, 10));
    } catch (HttpError | \RuntimeException $e) {
        App::json(['done' => true, 'error' => $e->getMessage(), 'percent' => 0, 'steps' => [], 'current' => 0], 200);
    }
});
route('POST', '/pki/root/crl', function () {
    App::checkCsrf();
    App::require('admin');
    Pki::renewRootCrl(passphrase(), vaultKey());
    App::flash('Root-CRL vernieuwd.');
    redirect('/pki');
});
route('POST', '/pki/ca/install', function () {
    App::checkCsrf();
    App::require('admin');
    $pass = passphrase();
    @set_time_limit(600);
    $steps = [];
    try {
        Pki::installIntermediate($pass, vaultKey(), function (string $s) use (&$steps) {
            $steps[] = $s;
        });
        App::flash('Intermediate CA geïnstalleerd en ACME is actief. Het portal gebruikt nu een eigen certificaat.');
    } catch (\Throwable $e) {
        App::flash('Installatie mislukt bij stap "' . end($steps) . '": ' . $e->getMessage(), 'err');
    }
    redirect('/pki');
});
// ---- root-passphrase opsplitsen (Shamir): delen maken en controleren; niets wordt opgeslagen
route('GET', '/pki/shamir', function () {
    App::require('admin');
    App::view('shamir', ['res' => null]);
});
route('POST', '/pki/shamir', function () {
    App::checkCsrf();
    $u = App::require('admin');
    [$k, $n] = array_map('intval', explode('/', post('scheme', '2/3')) + [1 => 3]);
    try {
        if (!in_array("$k/$n", ['2/3', '2/4', '3/4', '3/5'], true)) {
            throw new HttpError(400, 'Kies een verdeling.');
        }
        $p = passphrase(true);
        $shares = Shamir::split($p, $k, $n);
        App::audit('root_passphrase_split', "$k van $n, set " . Shamir::setOf($shares[0]), $u['username']);
        // direct tonen, niet via de sessie: sessies staan op schijf en de delen mogen nergens bewaard worden
        header('Cache-Control: no-store');
        App::view('shamir', ['res' => ['shares' => $shares, 'k' => $k, 'n' => $n, 'set' => Shamir::setOf($shares[0])]]);
    } catch (HttpError $e) {
        App::flash($e->getMessage(), 'err');
    }
    redirect('/pki/shamir');
});
route('POST', '/pki/shamir/check', function () {
    App::checkCsrf();
    App::require('admin');
    try {
        $sh = (string)($_POST['passphrase_shares'] ?? '');
        $p = Shamir::combine($sh);
        $ok = isset($_POST['passphrase']) && is_string($_POST['passphrase']) && $_POST['passphrase'] !== ''
            ? (hash_equals($p, $_POST['passphrase']) ? ' en komen overeen met de passphrase die je intypte' : null) : '';
        if ($ok === null) {
            App::flash('De delen combineren, maar NIET tot de passphrase die je intypte.', 'err');
        } else {
            App::flash('De delen zijn geldig (set ' . Shamir::setOf($sh) . ', ' . strlen($p) . ' tekens)' . $ok . '.');
        }
    } catch (HttpError $e) {
        App::flash($e->getMessage(), 'err');
    }
    redirect('/pki/shamir#controleren');
});
// ---- extra intermediate uitrollen (pop-up op /pki): de root tekent, met name constraints per domein/netwerk
route('POST', '/pki/ca/deploy', function () {
    App::checkCsrf();
    $u = App::require('admin');
    $form = array_intersect_key(array_map(fn($v) => is_string($v) ? mb_substr($v, 0, 2000) : '', $_POST),
        array_flip(['name', 'slug', 'key_type', 'days', 'dns', 'ips', 'excl', 'acme_host', 'no_constraints']));
    $steps = [];
    try {
        $pass = passphrase();
        $key = vaultKey();
        @set_time_limit(900);
        $c = Cas::deploy($form, $pass, $key, $u['username'], function (string $s) use (&$steps) {
            $steps[] = $s;
        });
        unset($_SESSION['ca_form']);
        App::flash("Intermediate {$c['name']} is uitgerold en actief. Kies hem in een template, of gebruik ACME: {$c['acme']}");
        redirect('/pki#ca-' . $c['slug']);
    } catch (Redirect $r) {
        throw $r;
    } catch (\Throwable $e) {
        $_SESSION['ca_form'] = $form;
        App::flash(($steps ? 'Uitrollen mislukt bij stap "' . end($steps) . '": ' : 'Uitrollen mislukt: ') . $e->getMessage(), 'err');
        redirect('/pki?uitrollen=1');
    }
});
route('POST', '/pki/ca/([a-z][a-z0-9]{1,15})/forget', function (string $slug) {
    App::checkCsrf();
    App::require('admin');
    Cas::forget($slug);
    App::flash("Mislukte uitrol $slug verwijderd.");
    redirect('/pki');
});
route('POST', '/pki/control/(ca(?:-[a-z][a-z0-9]{1,15})?)/(start|stop|restart)', function (string $svc, string $action) {
    App::checkCsrf();
    App::require('admin');
    App::agent()->call("control/$svc/$action", []);
    App::audit("control_$svc", $action);
    $slug = $svc === 'ca' ? '' : substr($svc, 3);
    App::flash('Intermediate ' . Cas::label($slug) . ": $action uitgevoerd");
    redirect('/pki');
});
route('POST', '/pki/portal-cert', function () {
    App::checkCsrf();
    App::require('admin');
    Pki::issuePortalCert();
    App::flash('Nieuw portal-certificaat uitgegeven.');
    redirect('/pki');
});
route('GET', '/pki/logs/(rzpki-[a-z]+(?:-[a-z][a-z0-9]{1,15})?)', function (string $name) {
    App::require('admin');
    $l = App::agent()->call("logs/$name?lines=300");
    App::view('logs', ['name' => $name, 'logs' => $l['logs'] ?? '']);
});

// ====================================================================== certificaten
route('GET', '/certs', function () {
    App::require();
    $status = $_GET['status'] ?? 'valid';
    $q = strtolower(trim((string)($_GET['q'] ?? '')));
    $certs = array_filter(Certs::all(), fn($c) => ($status === '' || $c['status'] === $status)
        && ($q === '' || str_contains(strtolower($c['cn'] . ' ' . $c['san'] . ' ' . $c['serial_hex']), $q)));
    App::view('certs', ['certs' => $certs, 'status' => $status, 'q' => $q, 'warn' => Templates::warnBySerial()]);
});
route('GET', '/certs/([0-9a-f]+)', function (string $hex) {
    App::require();
    $c = Certs::find($hex) ?? throw new HttpError(404, 'Certificaat niet gevonden');
    $st = App::$db->prepare('SELECT * FROM requests WHERE serial_hex = ?');
    $st->execute([$c['serial_hex']]);
    $req = $st->fetch() ?: null;
    $u = App::user();
    $mode = $req && ($req['requester'] === $u['username'] || App::can('approver')) ? keyMode($req, $u) : '';
    $tpl = $req ? (!empty($req['template_id']) ? Templates::get((int)$req['template_id']) : Templates::bySlug((string)$req['kind'])) : null;
    App::view('cert', ['c' => $c, 'info' => Crypto::certInfo($c['pem']), 'req' => $req, 'keyMode' => $mode, 'tpl' => $tpl,
        'timeline' => Monitor::timeline($req ? (int)$req['id'] : null, $c['serial_hex']), 'usedAt' => Monitor::installedAt($c['serial_hex']),
        'renewals' => $req ? Monitor::renewals((int)$req['id']) : [], 'deploys' => Deployments::forSerial($c['serial_hex'])]);
});
route('GET', '/certs/([0-9a-f]+)/(pem|der|fullchain)', function (string $hex, string $fmt) {
    App::require();
    $c = Certs::find($hex) ?? throw new HttpError(404, 'Certificaat niet gevonden');
    $name = preg_replace('/[^A-Za-z0-9._-]/', '_', $c['cn']);
    match ($fmt) {
        'der' => App::download(Crypto::pemToDer($c['pem']), "$name.cer", 'application/pkix-cert'),
        'fullchain' => App::download($c['pem'] . Cas::issuerOf($c['pem']), "$name-fullchain.pem", 'application/x-pem-file'),
        default => App::download($c['pem'], "$name.pem", 'application/x-pem-file'),
    };
});
route('POST', '/certs/([0-9a-f]+)/download', function (string $hex) {
    App::checkCsrf();
    App::require();
    $c = Certs::find($hex) ?? throw new HttpError(404, 'Certificaat niet gevonden');
    $o = Bundle::options(false);
    $name = Bundle::safeName($c['cn']);
    $pw = is_string($_POST['pfx_password'] ?? null) ? $_POST['pfx_password'] : '';
    App::audit('cert_downloaded', "{$c['cn']} {$c['serial_hex']}");
    Bundle::send(Bundle::files($name, $c['pem'], null, $pw, $o), "$name.zip", "{$c['cn']} ({$c['serial_hex']})", false);
});
route('POST', '/certs/download', function () {
    App::checkCsrf();
    App::require();
    $want = array_unique(array_filter((array)($_POST['serials'] ?? []), fn($x) => is_string($x) && preg_match('/^[0-9a-f]{1,64}$/', $x)));
    if (!$want) {
        throw new HttpError(400, 'Selecteer minstens één certificaat.');
    }
    if (count($want) > Bundle::MAX_BULK) {
        throw new HttpError(400, 'Maximaal ' . Bundle::MAX_BULK . ' certificaten per download.');
    }
    $u = App::user();
    $o = Bundle::options(!empty($u['uk_pub']));
    $pw = is_string($_POST['pfx_password'] ?? null) ? $_POST['pfx_password'] : '';
    if ($o['key'] && ($o['pfx'] || $o['keyenc']) && strlen($pw) < 8) {
        throw new HttpError(400, 'Kies een wachtwoord van minimaal 8 tekens voor de PFX / de versleutelde sleutelbestanden.');
    }
    $keys = [];
    if ($o['key']) {
        // Alleen eigen sleutels, met het accountwachtwoord (oude aanvragen met hetzelfde downloadwachtwoord gaan ook)
        $in = implode(',', array_fill(0, count($want), '?'));
        $st = App::$db->prepare("SELECT id, serial_hex, key_file FROM requests WHERE requester = ? AND status = 'issued'
            AND key_file IS NOT NULL AND key_file <> '' AND serial_hex IN ($in)");
        $st->execute([$u['username'], ...array_map(fn($h) => ltrim($h, '0'), array_values($want))]);
        $files = [];
        foreach ($st->fetchAll() as $rq) {
            $files[$rq['serial_hex']] = (string)$rq['key_file'];
        }
        if (!$files) {
            throw new HttpError(400, 'Bij de gekozen certificaten zit geen privésleutel van jou in de sleutelkluis. Zet "Privésleutels" uit.');
        }
        $keys = unlockKeys($u, 'owner', $files, '/certs');
    }
    $byHex = [];
    foreach (Certs::all() as $c) {
        $byHex[$c['serial_hex']] = $c;
    }
    $out = [];
    $used = [];
    $withKey = [];
    foreach ($want as $hex) {
        $c = $byHex[ltrim($hex, '0')] ?? null;
        if (!$c) {
            continue;
        }
        $dir = Bundle::safeName($c['cn']);
        if (isset($used[$dir])) {
            $dir .= '_' . substr($c['serial_hex'], 0, 8);
        }
        $used[$dir] = true;
        foreach (Bundle::files(Bundle::safeName($c['cn']), $c['pem'], $keys[$c['serial_hex']] ?? null, $pw, $o) as $n => $body) {
            $out["$dir/$n"] = $body;
        }
        if (isset($keys[$c['serial_hex']])) {
            $withKey[] = $dir;
        }
    }
    $files = $out;
    foreach ($keys as &$k) {
        sodium_memzero($k);
    }
    unset($k);
    if ($keys) {
        $st = App::$db->prepare("SELECT * FROM requests WHERE requester = ? AND serial_hex = ?");
        foreach (array_keys($keys) as $hex) {
            $st->execute([$u['username'], $hex]);
            if (($rq = $st->fetch()) && keyOnce($rq)) {
                Requests::deleteKey($rq);
            }
        }
    }
    if (!$files) {
        throw new HttpError(404, 'Geen van de gekozen certificaten gevonden.');
    }
    App::audit($withKey ? 'keys_downloaded' : 'certs_downloaded', count($used) . ' certificaten: ' . implode(', ', array_keys($used))
        . ($withKey ? ' - met sleutel: ' . implode(', ', $withKey) : ''));
    $files['LEESMIJ.txt'] = "Rz//PKI - " . count($used) . " certificaten\r\n\r\nEen map per certificaat.\r\n"
        . ($withKey ? "\r\nMet privesleutel (" . count($withKey) . "): " . implode(', ', $withKey) . "\r\n"
            . "Bewaar deze bestanden veilig. De sleutels blijven versleuteld in de Rz//PKI-sleutelkluis.\r\n"
            : "Privesleutels zitten hier niet in; zet daarvoor \"Privesleutels\" aan (alleen je eigen certificaten).\r\n");
    header('Cache-Control: no-store');
    App::download(Crypto::zip($files), 'rzpki-certificaten-' . date('Ymd-His') . '.zip', 'application/zip');
});
const REVOKE_REASONS = [0 => 'Niet gespecificeerd', 1 => 'Sleutel gecompromitteerd', 3 => 'Eigenaar gewijzigd',
    4 => 'Vervangen', 5 => 'Niet meer in gebruik'];
/** Certificaat intrekken: bij step-ca, de CRL opnieuw laten maken en bewaarde sleutels wissen (portal en API). */
function revokeCert(array $c, int $code, string $via = ''): void
{
    Cas::client($c['ca'] ?? '')->revoke($c['serial_dec'], $code, REVOKE_REASONS[$code]);
    @unlink(App::$data . '/cache/' . (($c['ca'] ?? '') === '' ? 'ica' : "ica-{$c['ca']}") . '.crl');
    $st = App::$db->prepare("SELECT * FROM requests WHERE serial_hex = ? AND key_file IS NOT NULL AND key_file <> ''");
    $st->execute([$c['serial_hex']]);
    foreach ($st->fetchAll() as $rq) {
        Requests::deleteKey($rq);
        App::audit('key_deleted', "#{$rq['id']} (certificaat ingetrokken)");
    }
    App::audit('cert_revoked', "{$c['cn']} {$c['serial_hex']} " . REVOKE_REASONS[$code] . $via);
}
route('POST', '/certs/([0-9a-f]+)/revoke', function (string $hex) {
    App::checkCsrf();
    App::require('approver');
    $c = Certs::find($hex) ?? throw new HttpError(404, 'Certificaat niet gevonden');
    $code = (int)post('reason', '0');
    if (!isset(REVOKE_REASONS[$code])) {
        throw new HttpError(400, 'Ongeldige reden');
    }
    revokeCert($c, $code);
    App::flash("Certificaat {$c['cn']} ingetrokken.");
    redirect("/certs/$hex");
});

// ====================================================================== aanvragen
route('GET', '/request', function () {
    $u = App::require();
    $tpls = Templates::forUser($u);
    $sel = Templates::find((string)($_GET['template'] ?? $_GET['kind'] ?? ''));
    if (!$sel || !isset($tpls[$sel['id']])) {
        $sel = $tpls ? reset($tpls) : null;
    }
    $acc = TemplateAccess::forUser($u['username']);
    $others = array_filter(Templates::all(true), fn($t) => Templates::requestable($t, $u));
    App::view('request', ['tpls' => $tpls, 'sel' => $sel, 'others' => $others, 'acc' => $acc]);
});
route('POST', '/request/access/(\d+)', function (string $id) {
    App::checkCsrf();
    $u = App::require();
    $t = Templates::get((int)$id) ?? throw new HttpError(404, 'Template niet gevonden');
    TemplateAccess::request($t, $u, post('reason'));
    App::flash("Toegang tot \"{$t['name']}\" aangevraagd. Een beheerder beslist; je ziet het resultaat hier" . (Mailer::configured() ? ' en krijgt een mail.' : '.'));
    redirect('/request#toegang');
});
route('POST', '/request/access/(\d+)/withdraw', function (string $id) {
    App::checkCsrf();
    $u = App::require();
    TemplateAccess::withdraw((int)$id, $u['username']);
    App::flash('Verzoek ingetrokken.');
    redirect('/request#toegang');
});
route('POST', '/request/preview', function () {
    App::checkCsrf();
    $u = App::require();
    $t = Templates::get((int)post('template'));
    if (!$t || !Templates::allowed($t, $u)) {
        App::json(['error' => 'Onbekend template.'], 400);
    }
    $mode = $t['key_source'] === 'csr' ? 'csr' : ($t['key_source'] === 'portal' ? 'generate' : (post('mode') === 'csr' ? 'csr' : 'generate'));
    $p = Preview::build($t, $u, $mode, ['csr' => post('csr'), 'cn' => post('cn'), 'sans' => post('sans'),
        'key_type' => post('key_type'), 'days' => post('days')]);
    App::json(['state' => $p['state'], 'errors' => count($p['errors']),
        'html' => $p['state'] === 'empty' ? '' : preview_box($p, $mode)]);
});
route('POST', '/request', function () {
    App::checkCsrf();
    $u = App::require();
    $t = Templates::get((int)post('template')) ?? throw new HttpError(400, 'Kies een template.');
    if (!Templates::allowed($t, $u)) {
        throw new HttpError(403, "Je mag het template \"{$t['name']}\" niet gebruiken.");
    }
    $days = (int)post('days') ?: null;
    $keyFile = null;
    $mode = $t['key_source'] === 'csr' ? 'csr' : ($t['key_source'] === 'portal' ? 'generate' : post('mode'));
    if ($mode === 'csr') {
        $csr = post('csr');
        if (!empty($_FILES['csr_file']['tmp_name']) && is_uploaded_file($_FILES['csr_file']['tmp_name'])) {
            $csr = (string)file_get_contents($_FILES['csr_file']['tmp_name']);
        }
    } else {
        $cn = post('cn');
        if ($cn === '' || mb_strlen($cn) > 64) {
            throw new HttpError(400, 'Common Name is verplicht (max 64 tekens).');
        }
        $sans = Requests::withCnSan($t, $cn, Crypto::parseSans(post('sans')));
        $kt = post('key_type', $t['key_default']);
        if (!in_array($kt, $t['key_types'], true)) {
            throw new HttpError(400, 'Dit sleuteltype is niet toegestaan bij dit template.');
        }
        // Eerst controleren met een tijdelijke sleutel van het gekozen type, zodat er geen sleutel wordt bewaard
        // voor een aanvraag die het template toch weigert.
        $key = Crypto::genKey($kt);
        $csr = Crypto::buildCsr($key, $cn, $t['subject']['o'] !== '' ? $t['subject']['o'] : App::setting('org'), $sans);
        Templates::check($t, Crypto::csrInfo($csr), $u, $days, true);
        if (empty($u['uk_pub'])) {
            // Nog geen persoonlijk sleutelslot (bijv. alleen met passkey ingelogd): eenmalig het wachtwoord vragen.
            $pw = is_string($_POST['account_password'] ?? null) ? $_POST['account_password'] : '';
            if (!password_verify($pw, $u['pwhash'])) {
                throw new HttpError(400, 'Vul je accountwachtwoord in; daarmee wordt je persoonlijke sleutelslot gemaakt.');
            }
            KeyVault::ensureUserKey($u['username'], $pw);
        }
        openssl_pkey_export($key, $keyPem);
        // Alleen versleuteld opslaan (sleutelkluis): eigenaar via het accountwachtwoord, beheerder via de kluissleutel.
        $keyFile = KeyVault::store($keyPem, $u['username']);
        sodium_memzero($keyPem);
    }
    try {
        $id = Requests::create((int)$t['id'], $csr, $keyFile, $u['username'], 'portal', post('note'), false, $days);
    } catch (\Throwable $e) {
        if ($keyFile !== null && !App::$db->query('SELECT COUNT(*) FROM requests WHERE key_file = ' . App::$db->quote($keyFile))->fetchColumn()) {
            KeyVault::wipeFile($keyFile);
        }
        throw $e;
    }
    $r = Requests::get($id);
    App::flash($r['status'] === 'issued' ? "Aanvraag #$id is automatisch goedgekeurd en uitgegeven."
        : "Aanvraag #$id ingediend. Een goedkeurder moet hem nog goedkeuren.");
    redirect("/requests/$id");
});
route('GET', '/requests', function () {
    $u = App::require();
    $all = !empty($_GET['all']) && App::can('approver');
    App::view('requests', ['items' => Requests::list($all ? null : $u['username']), 'all' => $all]);
});
function ownRequest(int $id, bool $ownerOnly = false): array
{
    $u = App::require();
    $r = Requests::get($id);
    if (!$r || ($r['requester'] !== $u['username'] && !App::can('approver'))) {
        throw new HttpError(404, 'Aanvraag niet gevonden');
    }
    if ($ownerOnly && $r['requester'] !== $u['username'] && $u['role'] !== 'admin') {
        throw new HttpError(403, 'Alleen de aanvrager kan de privésleutel downloaden.');
    }
    return $r;
}
/** Kluissleutel van de sleutelkluis uit een upload of geplakte tekst. */
function kvKey(string $field = 'kv_key', bool $required = true): string
{
    $k = '';
    $f = $_FILES[$field . '_file'] ?? null;
    if ($f && !empty($f['tmp_name']) && is_uploaded_file($f['tmp_name'])) {
        if ((int)$f['size'] > 8192) {
            throw new HttpError(400, 'Dit is geen Rz//PKI-kluissleutel (bestand te groot).');
        }
        $k = (string)file_get_contents($f['tmp_name']);
    } elseif (is_string($_POST[$field] ?? null)) {
        $k = trim($_POST[$field]);
    }
    if ($k === '' && !$required) {
        return '';
    }
    if ($k === '') {
        throw new HttpError(400, 'Kies het kluissleutelbestand (.key) of plak de inhoud.');
    }
    if (str_contains($k, '-----BEGIN RZPKI VAULT KEY-----')) {
        throw new HttpError(400, 'Dit is de root-sleutel, niet de kluissleutel van de sleutelkluis.');
    }
    if (!str_contains($k, '-----BEGIN RZPKI KEYVAULT KEY-----')) {
        throw new HttpError(400, 'Dit is geen Rz//PKI-kluissleutel (verwacht een .key-bestand dat begint met "-----BEGIN RZPKI KEYVAULT KEY-----").');
    }
    return $k;
}
/**
 * Hoe mag $u de sleutel van aanvraag $r openen? '' = niet, owner = accountwachtwoord, legacy = downloadwachtwoord
 * (oude aanvraag), vault = beheerder met de kluissleutel, unlinked = bestaat maar niet aan de eigenaar gekoppeld.
 * Goedkeurders kunnen sleutels van anderen nooit openen.
 */
function keyMode(?array $r, array $u): string
{
    if (!$r || empty($r['key_file']) || $r['status'] !== 'issued') {
        return '';
    }
    $s = KeyVault::state((string)$r['key_file']);
    if (!$s['present']) {
        return '';
    }
    $owner = $r['requester'] === $u['username'];
    if ($owner && !empty($s['legacy'])) {
        return 'legacy';
    }
    if ($owner && $s['owner_ok']) {
        return 'owner';
    }
    if ($u['role'] === 'admin' && $s['vault']) {
        return 'vault';
    }
    return $owner ? 'unlinked' : '';
}
/**
 * Sleutels ontgrendelen (accountwachtwoord, downloadwachtwoord of kluissleutel). Max. 5 mislukte pogingen per
 * 15 minuten per gebruiker. Bij een fout: melding en terug naar $back. @return array<int|string, string> [id => PEM]
 */
function unlockKeys(array $u, string $mode, array $files, string $back): array
{
    $st = App::$db->prepare("SELECT COUNT(*) FROM audit WHERE action = 'key_unlock_failed' AND username = ? AND ts > ?");
    $st->execute([$u['username'], time() - 900]);
    if ((int)$st->fetchColumn() >= 5) {
        App::flash('Te veel mislukte pogingen om een sleutel te openen. Wacht 15 minuten.', 'err');
        redirect($back);
    }
    try {
        if ($mode === 'vault') {
            $keys = KeyVault::openWithVault(kvKey(), $files);
            $why = 'kluissleutel past niet';
        } else {
            $pw = is_string($_POST['unlock_password'] ?? null) ? $_POST['unlock_password'] : '';
            $keys = $pw === '' ? [] : KeyVault::openAsOwner(App::getUser($u['username']), $pw, $files);
            $why = $mode === 'legacy' ? 'Onjuist downloadwachtwoord.' : 'Onjuist accountwachtwoord.';
        }
    } catch (HttpError $e) {
        $keys = [];
        $why = $e->getMessage();
    }
    if (!$keys) {
        App::audit('key_unlock_failed', implode(',', array_keys($files)) . " ($mode)");
        App::flash(($why === 'kluissleutel past niet' ? 'Deze kluissleutel opent de sleutel niet.' : $why) . ' De sleutel is niet geopend.', 'err');
        redirect($back);
    }
    return $keys;
}
/** Template met "eenmalig downloaden"? */
function keyOnce(array $r): bool
{
    $t = !empty($r['template_id']) ? Templates::get((int)$r['template_id']) : null;
    return $t !== null && $t['export'] === 'once';
}
/** Terug naar een certificaat- of aanvraagpagina (alleen eigen paden). */
function backTo(string $default): string
{
    $b = post('back');
    return preg_match('#^/(certs/[0-9a-f]+|requests/\d+)$#', $b) ? $b : $default;
}
route('GET', '/requests/(\d+)', function (string $id) {
    $r = ownRequest((int)$id);
    $s = $r['key_file'] ? KeyVault::state((string)$r['key_file']) : ['present' => false];
    App::view('request_detail', ['r' => $r, 'hasKey' => $s['present'], 'keyState' => $s, 'keyMode' => keyMode($r, App::user()),
        'tpl' => !empty($r['template_id']) ? Templates::get((int)$r['template_id']) : Templates::bySlug((string)$r['kind']),
        'info' => $r['cert_pem'] ? Crypto::certInfo($r['cert_pem']) : null,
        'timeline' => Monitor::timeline((int)$r['id'], $r['serial_hex'] ?: null), 'renewals' => Monitor::renewals((int)$r['id']),
        'usedAt' => $r['serial_hex'] ? Monitor::installedAt((string)$r['serial_hex']) : [],
        'deploys' => Deployments::forRequest((int)$r['id'], (string)$r['serial_hex'])]);
});
/** Vernieuwen: nieuwe aanvraag met dezelfde namen, hetzelfde template en dezelfde geldigheid. */
function renewKeyType(string $csr, array $t): string
{
    $info = Crypto::csrInfo($csr);
    $kt = match (true) {
        str_starts_with($info['key'], 'RSA ') => 'rsa' . (int)substr($info['key'], 4),
        str_contains($info['key'], 'prime256v1') => 'ec256',
        str_contains($info['key'], 'secp384r1') => 'ec384',
        default => '',
    };
    return in_array($kt, $t['key_types'], true) ? $kt : $t['key_default'];
}
route('POST', '/requests/(\d+)/renew', function (string $id) {
    App::checkCsrf();
    $u = App::require();
    $r = ownRequest((int)$id, true);
    if ($r['status'] !== 'issued' || !$r['csr']) {
        throw new HttpError(409, 'Alleen een uitgegeven certificaat kan worden vernieuwd.');
    }
    $t = (!empty($r['template_id']) ? Templates::get((int)$r['template_id']) : null) ?? Templates::bySlug((string)$r['kind'])
        ?? throw new HttpError(409, 'Het template van deze aanvraag bestaat niet meer. Vraag een nieuw certificaat aan.');
    $owner = App::getUser($r['requester']) ?? throw new HttpError(409, 'De aanvrager bestaat niet meer.');
    if (!Templates::allowed($t, $owner)) {
        throw new HttpError(403, "{$owner['username']} mag het template \"{$t['name']}\" niet (meer) gebruiken.");
    }
    $mode = post('mode') === 'reuse' || $t['key_source'] === 'csr' ? 'reuse' : 'new';
    $keyFile = null;
    if ($mode === 'reuse') {
        $csr = $r['csr'];
    } else {
        if ($t['key_source'] === 'csr') {
            throw new HttpError(400, 'Dit template accepteert alleen een eigen CSR.');
        }
        $key = Crypto::genKey(renewKeyType($r['csr'], $t));
        $csr = Crypto::buildCsr($key, $r['cn'], $t['subject']['o'] !== '' ? $t['subject']['o'] : App::setting('org'), $r['sans']);
        Templates::check($t, Crypto::csrInfo($csr), $owner, !empty($r['days']) ? (int)$r['days'] : null, true);
        if (empty($owner['uk_pub'])) {
            if ($owner['username'] !== $u['username']) {
                throw new HttpError(409, "{$owner['username']} heeft nog geen persoonlijk sleutelslot. Laat {$owner['username']} zelf vernieuwen, of kies 'zelfde sleutel'.");
            }
            $pw = is_string($_POST['account_password'] ?? null) ? $_POST['account_password'] : '';
            if (!password_verify($pw, $u['pwhash'])) {
                throw new HttpError(400, 'Vul je accountwachtwoord in; daarmee wordt je persoonlijke sleutelslot gemaakt.');
            }
            KeyVault::ensureUserKey($u['username'], $pw);
        }
        openssl_pkey_export($key, $keyPem);
        $keyFile = KeyVault::store($keyPem, $owner['username']);
        sodium_memzero($keyPem);
    }
    $note = "Vernieuwing van #{$r['id']}" . ($owner['username'] !== $u['username'] ? " door {$u['username']}" : '')
        . ($mode === 'reuse' ? ' (zelfde sleutel)' : ' (nieuwe sleutel)');
    try {
        $nid = Requests::create((int)$t['id'], $csr, $keyFile, $owner['username'], 'portal', $note, false, !empty($r['days']) ? (int)$r['days'] : null);
    } catch (\Throwable $e) {
        if ($keyFile !== null && !App::$db->query('SELECT COUNT(*) FROM requests WHERE key_file = ' . App::$db->quote($keyFile))->fetchColumn()) {
            KeyVault::wipeFile($keyFile);
        }
        throw $e;
    }
    App::audit('request_renewed', "#{$r['id']} → #$nid ($mode)");
    $nr = Requests::get($nid);
    App::flash($nr['status'] === 'issued' ? "Vernieuwd: aanvraag #$nid is uitgegeven. Download het nieuwe certificaat en installeer het; het oude blijft geldig tot de verloopdatum."
        : "Vernieuwing ingediend als aanvraag #$nid. Een goedkeurder moet hem nog goedkeuren.");
    redirect("/requests/$nid");
});
route('GET', '/requests/(\d+)/(cert|fullchain)', function (string $id, string $what) {
    $r = ownRequest((int)$id);
    $name = preg_replace('/[^A-Za-z0-9._-]/', '_', $r['cn']);
    if ($r['status'] !== 'issued') {
        throw new HttpError(409, 'Nog niet uitgegeven');
    }
    App::download($what === 'cert' ? $r['cert_pem'] : Requests::fullchain($r),
        $name . ($what === 'cert' ? '.pem' : '-fullchain.pem'), 'application/x-pem-file');
});
/**
 * Downloaden met schuifjes: certificaat, intermediate, root en eventueel de privésleutel, in PEM, PFX en/of DER.
 * De sleutel wordt alleen in het geheugen ontsleuteld; het versleutelde bestand in de kluis blijft staan.
 */
route('POST', '/requests/(\d+)/download', function (string $id) {
    App::checkCsrf();
    $r = ownRequest((int)$id);
    $back = backTo("/requests/$id");
    if ($r['status'] !== 'issued') {
        throw new HttpError(409, 'Dit certificaat is nog niet uitgegeven.');
    }
    $u = App::user();
    $mode = keyMode($r, $u);
    $o = Bundle::options(in_array($mode, ['owner', 'legacy', 'vault'], true));
    $pw = is_string($_POST['pfx_password'] ?? null) ? $_POST['pfx_password'] : '';
    if ($o['key'] && ($o['pfx'] || $o['keyenc']) && strlen($pw) < 8) {
        App::flash('Kies een wachtwoord van minimaal 8 tekens voor de PFX / het versleutelde sleutelbestand.', 'err');
        redirect($back);
    }
    $keyPem = null;
    if ($o['key']) {
        $keyPem = unlockKeys($u, $mode, [(int)$id => (string)$r['key_file']], $back)[(int)$id] ?? null;
    }
    $name = Bundle::safeName($r['cn']);
    $files = Bundle::files($name, $r['cert_pem'], $keyPem, $pw, $o);
    $what = implode(',', array_keys(array_filter($o)));
    if ($keyPem !== null) {
        sodium_memzero($keyPem);
        App::$db->prepare('UPDATE requests SET key_downloaded_at = ? WHERE id = ?')->execute([time(), (int)$id]);
        $once = keyOnce($r);
        if ($once) { // template "eenmalig": na de download van de server
            Requests::deleteKey($r);
        }
        App::audit('key_downloaded', "#$id ($what)" . ($mode === 'vault' ? " via kluissleutel, eigenaar {$r['requester']}" : '')
            . ($once ? ' - eenmalig, van de server gewist' : ''));
    } else {
        App::audit('cert_downloaded', "#$id ($what)");
    }
    Bundle::send($files, "$name.zip", "$name (aanvraag #$id)", $o['key']);
});
route('POST', '/requests/(\d+)/delete-key', function (string $id) {
    App::checkCsrf();
    $r = ownRequest((int)$id, true);
    if ($r['key_file']) {
        Requests::deleteKey($r);
        App::audit('key_deleted', "#$id");
        App::flash('Privésleutel uit de sleutelkluis gewist.');
    }
    redirect("/requests/$id");
});
route('POST', '/requests/(\d+)/cancel', function (string $id) {
    App::checkCsrf();
    $r = ownRequest((int)$id);
    if ($r['status'] === 'pending') {
        App::$db->prepare("UPDATE requests SET status = 'canceled' WHERE id = ?")->execute([(int)$id]);
        Requests::deleteKey($r);
        App::audit('request_canceled', "#$id");
    }
    redirect("/requests/$id");
});

// ====================================================================== pending
route('GET', '/pending', function () {
    App::require('approver');
    App::view('pending', ['items' => Requests::list(null, 'pending')]);
});
route('POST', '/pending/(\d+)/(approve|reject)', function (string $id, string $action) {
    App::checkCsrf();
    $u = App::require('approver');
    if ($action === 'approve') {
        $r = Requests::approve((int)$id, $u['username']);
        App::flash("Aanvraag #$id goedgekeurd — certificaat {$r['serial_hex']} uitgegeven.");
    } else {
        Requests::reject((int)$id, $u['username'], post('reason'));
        App::flash("Aanvraag #$id afgewezen.", 'warn');
    }
    redirect(post('back', '/pending') === "/requests/$id" ? "/requests/$id" : '/pending');
});

// ====================================================================== ACME, downloads
route('GET', '/acme', function () {
    App::require();
    App::view('acme');
});
route('GET', '/downloads', function () {
    App::require();
    $files = [];
    foreach (glob('/var/www/downloads/*') ?: [] as $f) {
        $files[] = ['name' => basename($f), 'size' => filesize($f), 'sha256' => hash_file('sha256', $f)];
    }
    App::view('downloads', ['files' => $files]);
});
route('GET', '/downloads/([A-Za-z0-9._-]+)', function (string $f) {
    $path = "/var/www/downloads/$f";
    if (!is_file($path)) {
        throw new HttpError(404, 'Niet gevonden');
    }
    App::download((string)file_get_contents($path), $f, 'application/octet-stream');
});

// ====================================================================== GPG / RPM
route('GET', '/gpg', function () {
    App::require('approver');
    App::view('gpg', ['keys' => Gpg::keys()]);
});
route('POST', '/gpg/generate', function () {
    App::checkCsrf();
    App::require('admin');
    Gpg::generate(post('name'), post('email'), (int)post('years', '3'));
    App::audit('gpg_key_generated', post('name') . ' <' . post('email') . '>');
    App::flash('GPG-sleutel aangemaakt');
    redirect('/gpg');
});
route('GET', '/gpg/([A-F0-9]{40})/public', function (string $fpr) {
    App::require();
    App::download(Gpg::publicKey($fpr), 'RPM-GPG-KEY-rzpki-' . substr($fpr, -8), 'application/pgp-keys');
});
route('POST', '/gpg/sign', function () {
    App::checkCsrf();
    App::require('approver');
    $f = $_FILES['rpm'] ?? null;
    if (!$f || !is_uploaded_file($f['tmp_name']) || !str_ends_with(strtolower($f['name']), '.rpm')) {
        throw new HttpError(400, 'Upload een .rpm-bestand');
    }
    $tmp = tempnam(sys_get_temp_dir(), 'rpm') . '.rpm';
    move_uploaded_file($f['tmp_name'], $tmp);
    try {
        Gpg::signRpm($tmp, post('fpr'));
        App::audit('rpm_signed', $f['name'] . ' ' . substr(post('fpr'), -16));
        App::download((string)file_get_contents($tmp), $f['name'], 'application/x-rpm');
    } finally {
        @unlink($tmp);
    }
});

// ====================================================================== gebruikers & tokens
route('GET', '/users', function () {
    App::require('admin');
    $users = App::$db->query('SELECT * FROM users ORDER BY username')->fetchAll();
    foreach ($users as &$x) {
        $x['mfa'] = Mfa::status($x['username']);
        $x['mfa_required'] = Mfa::required($x);
    }
    App::view('users', ['users' => $users]);
});
route('POST', '/users', function () {
    App::checkCsrf();
    App::require('admin');
    $u = strtolower(post('username'));
    if (!preg_match('/^[a-z0-9._-]{3,32}$/', $u) || App::getUser($u)) {
        App::flash('Ongeldige of bestaande gebruikersnaam', 'err');
    } elseif ($p = App::pwProblem(post('password'))) {
        App::flash($p, 'err');
    } else {
        App::createUser($u, post('fullname'), post('email'), post('role'), post('password'));
        App::audit('user_created', "$u (" . post('role') . ')');
        App::flash("Gebruiker $u aangemaakt");
    }
    redirect('/users');
});
route('POST', '/users/([a-z0-9._-]+)', function (string $name) {
    App::checkCsrf();
    $me = App::require('admin');
    $t = App::getUser($name) ?? throw new HttpError(404, 'Onbekende gebruiker');
    $role = isset(App::ROLES[post('role')]) ? post('role') : $t['role'];
    $active = isset($_POST['active']) ? 1 : 0;
    if ($name === $me['username'] && ($role !== 'admin' || !$active)) {
        App::flash('Je kunt jezelf niet degraderen of uitschakelen', 'err');
        redirect('/users');
    }
    App::$db->prepare('UPDATE users SET role = ?, active = ? WHERE username = ?')->execute([$role, $active, $name]);
    if (post('password') !== '') {
        if ($p = App::pwProblem(post('password'))) {
            App::flash($p, 'err');
            redirect('/users');
        }
        App::$db->prepare('UPDATE users SET pwhash = ? WHERE username = ?')->execute([password_hash(post('password'), PASSWORD_DEFAULT), $name]);
        // Het oude sleutelslot is met het oude wachtwoord afgesloten: nieuw slot, oude sleutels via de kluis opnieuw koppelen.
        KeyVault::newUserKey($name, post('password'));
        $n = KeyVault::stats()['unlinked'][$name] ?? 0;
        if ($n > 0) {
            App::flash("Nieuw wachtwoord voor $name. $name kan $n opgeslagen privésleutel(s) pas weer openen nadat je ze op de PKI-pagina "
                . 'opnieuw koppelt met de kluissleutel (Sleutelkluis → Opnieuw koppelen).', 'warn');
        }
    }
    if (isset($_POST['mfa_reset']) && Mfa::enabled($name)) {
        Mfa::reset($name);
        App::audit('mfa_reset', $name);
        App::flash("Tweestapsverificatie van $name is gewist. Bij de volgende login moet $name opnieuw instellen" . (Mfa::required(App::getUser($name)) ? '.' : ' (als dat verplicht is).'), 'warn');
    }
    App::audit('user_updated', "$name role=$role active=$active");
    App::flash("Gebruiker $name bijgewerkt");
    redirect('/users');
});
// ====================================================================== templates (beheer)
route('GET', '/templates', function () {
    App::require('admin');
    $all = Templates::all();
    $use = [];
    foreach (App::$db->query('SELECT template_id, COUNT(*) n FROM requests WHERE template_id IS NOT NULL GROUP BY template_id') as $r) {
        $use[(int)$r['template_id']] = (int)$r['n'];
    }
    App::view('templates', ['tpls' => $all, 'use' => $use, 'pendingAccess' => TemplateAccess::pending(), 'grants' => TemplateAccess::grants()]);
});
route('POST', '/templates/access/(\d+)/(approve|reject|revoke)', function (string $id, string $action) {
    App::checkCsrf();
    $u = App::require('admin');
    if ($action === 'approve') {
        $days = (int)post('days');
        TemplateAccess::approve((int)$id, $u['username'], $days > 0 ? min($days, 3650) : null, post('note'));
        App::flash('Toegang toegekend.');
    } elseif ($action === 'reject') {
        TemplateAccess::reject((int)$id, $u['username'], post('note'));
        App::flash('Verzoek afgewezen.');
    } else {
        TemplateAccess::revoke((int)$id, $u['username']);
        App::flash('Toegang ingetrokken.');
    }
    $back = post('back');
    redirect(preg_match('#^/templates(/\d+)?$#', $back) ? $back . '#toegang' : '/templates#toegang');
});
route('GET', '/templates/new', function () {
    App::require('admin');
    $t = Templates::blank();
    if ($src = Templates::get((int)($_GET['copy'] ?? 0))) {
        $t = $src;
        unset($t['id']);
        $t['name'] = mb_substr($src['name'] . ' (kopie)', 0, 64);
        $t['slug'] = mb_substr($src['slug'], 0, 11) . '-kopie';
    }
    App::view('template_edit', ['t' => $t]);
});
route('GET', '/templates/(\d+)', function (string $id) {
    App::require('admin');
    App::view('template_edit', ['t' => Templates::get((int)$id) ?? throw new HttpError(404, 'Template niet gevonden'),
        'grants' => TemplateAccess::grants((int)$id)]);
});
route('POST', '/templates', function () {
    App::checkCsrf();
    App::require('admin');
    $t = Templates::fromPost($_POST);
    $id = Templates::save($t, null);
    App::audit('template_created', "{$t['slug']} {$t['name']}");
    App::flash("Template \"{$t['name']}\" aangemaakt.");
    redirect('/templates');
});
route('POST', '/templates/(\d+)', function (string $id) {
    App::checkCsrf();
    App::require('admin');
    $old = Templates::get((int)$id) ?? throw new HttpError(404, 'Template niet gevonden');
    $t = Templates::fromPost($_POST, $old);
    if ($t['slug'] !== $old['slug'] && Templates::inUse($old['id'])) {
        throw new HttpError(400, 'De code van een template dat al gebruikt is, kan niet meer veranderen (de CLI en oude aanvragen gebruiken hem).');
    }
    Templates::save($t, (int)$id);
    App::audit('template_updated', "{$t['slug']} {$t['name']}");
    App::flash("Template \"{$t['name']}\" opgeslagen. Geldt voor nieuwe aanvragen; bestaande certificaten veranderen niet.");
    redirect('/templates');
});
route('POST', '/templates/(\d+)/delete', function (string $id) {
    App::checkCsrf();
    App::require('admin');
    $t = Templates::get((int)$id) ?? throw new HttpError(404, 'Template niet gevonden');
    if ($n = Templates::inUse($t['id'])) {
        App::$db->prepare('UPDATE templates SET active = 0 WHERE id = ?')->execute([$t['id']]);
        App::flash("\"{$t['name']}\" is $n keer gebruikt en daarom uitgezet in plaats van verwijderd.", 'warn');
    } else {
        App::$db->prepare('DELETE FROM templates WHERE id = ?')->execute([$t['id']]);
        App::flash("Template \"{$t['name']}\" verwijderd.");
    }
    App::audit('template_deleted', "{$t['slug']} {$t['name']}");
    redirect('/templates');
});
route('POST', '/templates/ca', function () {
    App::checkCsrf();
    App::require('admin');
    Pki::ensureCaConfig();
    App::flash('De CA is bijgewerkt voor certificaattemplates.');
    redirect('/templates');
});

route('GET', '/tokens', function () {
    $u = App::require();
    $st = App::$db->prepare('SELECT * FROM tokens WHERE username = ? ORDER BY id DESC');
    $st->execute([$u['username']]);
    $new = $_SESSION['new_token'] ?? null;
    unset($_SESSION['new_token']);
    App::view('tokens', ['tokens' => $st->fetchAll(), 'new' => $new]);
});
route('POST', '/tokens', function () {
    App::checkCsrf();
    $u = App::require();
    $name = post('name');
    if (!preg_match('/^[A-Za-z0-9 ._-]{2,64}$/', $name)) {
        throw new HttpError(400, 'Ongeldige naam');
    }
    $auto = isset($_POST['auto_approve']) && $u['role'] === 'admin' ? 1 : 0;
    $rev = isset($_POST['can_revoke']) ? 1 : 0;
    $token = 'rzp_' . StepCa::b64u(random_bytes(30));
    App::$db->prepare('INSERT INTO tokens(username, name, token_hash, auto_approve, can_revoke, created_at) VALUES(?,?,?,?,?,?)')
        ->execute([$u['username'], $name, hash('sha256', $token), $auto, $rev, time()]);
    App::audit('token_created', $name . ($auto ? ' (auto-approve)' : '') . ($rev ? ' (eigen certificaten intrekken)' : ''));
    $_SESSION['new_token'] = $token;
    redirect('/tokens');
});
// Bestaande token: "mag eigen certificaten intrekken" aan of uit (de token zelf blijft hetzelfde)
route('POST', '/tokens/(\d+)/revoke-right', function (string $id) {
    App::checkCsrf();
    $u = App::require();
    $on = post('on') === '1' ? 1 : 0;
    $st = App::$db->prepare('UPDATE tokens SET can_revoke = ? WHERE id = ? AND username = ?');
    $st->execute([$on, (int)$id, $u['username']]);
    if ($st->rowCount() > 0) {
        App::audit('token_revoke_right', "#$id " . ($on ? 'aan' : 'uit'));
    }
    redirect('/tokens');
});
route('POST', '/tokens/(\d+)/delete', function (string $id) {
    App::checkCsrf();
    $u = App::require();
    App::$db->prepare('DELETE FROM tokens WHERE id = ? AND username = ?')->execute([(int)$id, $u['username']]);
    App::audit('token_deleted', "#$id");
    redirect('/tokens');
});
route('GET', '/audit', function () {
    App::require('admin');
    App::view('audit', ['rows' => App::$db->query('SELECT * FROM audit ORDER BY id DESC LIMIT 300')->fetchAll()]);
});

// ====================================================================== API (CLI)
function apiUser(): array
{
    $h = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if (!preg_match('/^Bearer\s+(rzp_[A-Za-z0-9_-]{20,})$/', $h, $m)) {
        throw new HttpError(401, 'API-token ontbreekt (Authorization: Bearer rzp_...)');
    }
    $st = App::$db->prepare('SELECT * FROM tokens WHERE token_hash = ?');
    $st->execute([hash('sha256', $m[1])]);
    $t = $st->fetch() ?: throw new HttpError(401, 'Ongeldig token');
    $u = App::getUser($t['username']);
    if (!$u || !$u['active']) {
        throw new HttpError(401, 'Gebruiker uitgeschakeld');
    }
    App::$db->prepare('UPDATE tokens SET last_used = ? WHERE id = ?')->execute([time(), $t['id']]);
    App::setApiUser($u);
    return [$u, $t];
}
function apiRequest(array $r): array
{
    return ['id' => (int)$r['id'], 'kind' => $r['kind'], 'template' => $r['kind'], 'cn' => $r['cn'], 'sans' => $r['sans'], 'status' => $r['status'],
        'serial' => $r['serial_hex'], 'created_at' => (int)$r['created_at'], 'error' => $r['error'],
        'certificate' => $r['status'] === 'issued' ? $r['cert_pem'] : null,
        'chain' => $r['status'] === 'issued' ? $r['chain_pem'] : null];
}
route('GET', '/api/v1/ca', fn() => App::json(['root' => Pki::publicFile('root.crt.pem'),
    'intermediate' => Pki::publicFile('intermediate.crt.pem'), 'fqdn' => App::setting('fqdn'),
    'acme_directory' => 'https://' . App::setting('fqdn') . ':' . (getenv('CA_PUBLIC_PORT') ?: '9000') . '/acme/acme/directory',
    'intermediates' => array_values(array_map(fn($c) => ['code' => $c['slug'] === '' ? 'standaard' : $c['slug'], 'name' => $c['name'],
        'certificate' => $c['cert_pem'], 'constraints' => $c['nc'], 'acme_directory' => $c['acme']], Cas::all(true)))]));
route('GET', '/api/v1/templates', function () {
    [$u] = apiUser();
    App::json(array_values(array_map(fn($t) => ['id' => $t['id'], 'code' => $t['slug'], 'name' => $t['name'],
        'description' => $t['description'], 'days' => $t['days'], 'max_days' => $t['max_days'], 'eku' => $t['eku'],
        'key_types' => $t['key_types'], 'key_default' => $t['key_default'], 'key_source' => $t['key_source'], 'approval' => $t['approval'],
        'san' => $t['san'], 'win_noexport' => $t['win_noexport'],
        'domains' => $t['restrict_domains'] ? $t['domains'] : []], Templates::forUser($u))));
});
route('GET', '/api/v1/me', function () {
    [$u, $t] = apiUser();
    App::json(['username' => $u['username'], 'role' => $u['role'], 'token' => $t['name'], 'auto_approve' => (bool)$t['auto_approve']]);
});
route('GET', '/api/v1/status', function () {
    [$u] = apiUser();
    if ($u['role'] !== 'admin') {
        throw new HttpError(403, 'Alleen voor tokens van een beheerder.');
    }
    App::json(Monitor::status());
});
route('POST', '/api/v1/requests', function () {
    [$u, $t] = apiUser();
    $b = json_decode((string)file_get_contents('php://input'), true) ?: [];
    $id = Requests::create((string)($b['template'] ?? $b['kind'] ?? 'web'), (string)($b['csr'] ?? ''), null, $u['username'], 'api',
        (string)($b['note'] ?? 'via CLI'), (bool)$t['auto_approve'], isset($b['days']) ? (int)$b['days'] : null);
    App::json(apiRequest(Requests::get($id)), 201);
});
route('POST', '/api/v1/deployments', function () {
    [$u] = apiUser();
    $b = json_decode((string)file_get_contents('php://input'), true);
    if (!is_array($b)) {
        throw new HttpError(400, 'JSON verwacht');
    }
    App::json(Deployments::report($u, $b));
});
route('GET', '/api/v1/requests', function () {
    [$u] = apiUser();
    App::json(array_map('RzPKI\apiRequest', Requests::list($u['username'], null, 100)));
});
/*
 * Een eigen certificaat intrekken via de API (bijv. RzSense ruimt certificaten op die hij niet meer gebruikt).
 * Alleen met een token met "Mag eigen certificaten intrekken", alleen certificaten die via een aanvraag van dezelfde
 * gebruiker zijn uitgegeven, en alleen met de reden Vervangen (4) of Niet meer in gebruik (5). "Sleutel
 * gecompromitteerd" en andermans certificaten blijven handwerk in het portal.
 */
route('POST', '/api/v1/certs/([0-9a-fA-F]{1,80})/revoke', function (string $hex) {
    [$u, $t] = apiUser();
    if (empty($t['can_revoke'])) {
        throw new HttpError(403, 'Dit token mag geen certificaten intrekken (zet "Mag eigen certificaten intrekken" aan bij API-tokens).');
    }
    $hex = strtolower(ltrim($hex, '0')) ?: '0';
    $b = json_decode((string)file_get_contents('php://input'), true) ?: [];
    $code = (int)($b['reason'] ?? 5);
    if (!in_array($code, [4, 5], true)) {
        throw new HttpError(400, 'Via de API alleen met de reden 4 (Vervangen) of 5 (Niet meer in gebruik).');
    }
    $st = App::$db->prepare("SELECT id FROM requests WHERE serial_hex = ? AND requester = ? AND status = 'issued'");
    $st->execute([$hex, $u['username']]);
    $c = $st->fetchColumn() !== false ? Certs::find($hex) : null;
    if ($c === null) {
        throw new HttpError(404, 'Niet gevonden (of niet door deze gebruiker aangevraagd)');
    }
    if ($c['status'] === 'revoked') {
        App::json(['serial' => $hex, 'status' => 'revoked', 'already' => true]);
    }
    if ($c['status'] === 'expired') {
        App::json(['serial' => $hex, 'status' => 'expired']);
    }
    revokeCert($c, $code, ' (API, token ' . $t['name'] . ')');
    App::json(['serial' => $hex, 'status' => 'revoked']);
});
route('GET', '/api/v1/requests/(\d+)', function (string $id) {
    [$u] = apiUser();
    $r = Requests::get((int)$id);
    if (!$r || ($r['requester'] !== $u['username'] && !App::can('approver'))) {
        throw new HttpError(404, 'Niet gevonden');
    }
    App::json(apiRequest($r));
});

// ====================================================================== onderhoud (update / herstel)
/** Onderhoudspagina; werkt zonder database en zonder login (die zijn tijdens herstel niet beschikbaar). */
function maintenance_page(?array $m): never
{
    http_response_code(503);
    header('Retry-After: 10');
    header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:");
    $job = preg_match('/^[0-9a-f]{16}$/', (string)($_GET['job'] ?? $m['job'] ?? '')) ? (string)($_GET['job'] ?? $m['job']) : '';
    $kind = $m['kind'] ?? ($job ? 'restore' : 'ops');
    $next = $kind === 'restore' ? '/backup' : '/updates';
    $title = $m['title'] ?? ($kind === 'restore' ? 'Backup terugzetten' : 'Onderhoud');
    echo '<!doctype html><html lang="nl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        . '<title>' . e($title) . ' · ' . Brand::NAME . '</title><script src="/assets/theme.js"></script><link rel="stylesheet" href="/assets/style.css?v=' . @filemtime(__DIR__ . '/assets/style.css') . '"></head>'
        . '<body class="auth"><div class="login-wrap"><div class="login-col"><div class="brand-big">' . Brand::logo(true) . '</div>'
        . '<div class="card" id="maint" data-job="' . e($job) . '" data-next="' . $next . '"><h2 id="m-title">' . e($title) . '</h2>'
        . '<div class="progress"><div class="bar" id="m-bar" style="width:5%"></div></div>'
        . '<p id="m-step" class="small">Bezig…</p><p class="small mute">Het portal is zo weer bereikbaar; deze pagina ververst vanzelf. '
        . 'Na een volledig herstel of een update moet je mogelijk opnieuw inloggen.</p>'
        . '<div id="m-error" class="flash err" hidden></div><div class="actions"><a class="btn" id="m-next" href="' . $next . '" hidden>Verder →</a></div>'
        . '<noscript><meta http-equiv="refresh" content="10"></noscript></div></div></div><script src="/assets/app.js"></script></body></html>';
    exit;
}
function maintenance_status(): never
{
    $m = Ops::maintenance();
    $out = ['active' => $m !== null, 'kind' => $m['kind'] ?? null, 'title' => $m['title'] ?? null];
    $job = (string)($_GET['job'] ?? ($m['job'] ?? ''));
    try {
        if (preg_match('/^[0-9a-f]{16}$/', $job)) {
            $j = App::agent()->call('jobs/' . $job, null, 5);
            $out += ['steps' => $j['steps'], 'current' => $j['current'], 'done' => $j['done'], 'error' => $j['error'] ?? '', 'percent' => $j['percent']];
            $out['active'] = $out['active'] || !$j['done'];
        } else {
            $st = App::agent()->call('ops/status', null, 5)['status'] ?? [];
            $out += ['step' => $st['step'] ?? '', 'state' => $st['state'] ?? '', 'msg' => $st['msg'] ?? '', 'op' => $st['op'] ?? ''];
        }
    } catch (\Throwable $e) {
        $out['agent'] = 'onbereikbaar';
    }
    header('Cache-Control: no-store');
    App::json($out);
}

// ====================================================================== updates
route('GET', '/updates', function () {
    App::require('admin');
    App::view('updates', ['ops' => Ops::status(true, (string)($_GET['log'] ?? ''))]);
});
route('GET', '/ops/status', function () {
    App::require('admin');
    $st = Ops::status(true);
    App::json(['installed' => $st['installed'] ?? false, 'pending' => $st['pending'] ?? false, 'status' => $st['status'] ?? [],
        'maintenance' => Ops::maintenance() !== null, 'log' => $st['log'] ?? '']);
});
route('POST', '/updates/check', function () {
    App::checkCsrf();
    App::require('admin');
    Ops::request('check');
    App::flash('Er wordt gezocht naar een nieuwe versie; dit duurt een paar seconden.');
    redirect('/updates');
});
route('POST', '/updates/run', function () {
    App::checkCsrf();
    $u = App::require('admin');
    Ops::confirm($u);
    $tag = post('tag');
    $v = Ops::status(true)['version'] ?? [];
    if ($tag === '' || $tag !== ($v['latest'] ?? '') || empty($v['available'])) {
        throw new HttpError(409, 'Deze versie is niet (meer) beschikbaar; ververs de pagina.');
    }
    Ops::request('update', ['tag' => $tag]);
    redirect('/updates?started=1');
});
route('POST', '/updates/settings', function () {
    App::checkCsrf();
    App::require('admin');
    $t = post('update_time');
    if (!preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', $t)) {
        throw new HttpError(400, 'Tijd moet UU:MM zijn, bijv. 03:30.');
    }
    $ch = post('update_channel', Ops::channel());
    if (!isset(Ops::CHANNELS[$ch])) {
        throw new HttpError(400, 'Onbekend updatekanaal.');
    }
    $changed = $ch !== Ops::channel();
    App::saveSettings(['update_auto' => isset($_POST['update_auto']) ? '1' : '0', 'update_time' => $t, 'update_channel' => $ch]);
    App::audit('update_settings', 'kanaal ' . $ch . '; ' . (isset($_POST['update_auto']) ? 'automatisch om ' : 'handmatig; tijd ') . $t);
    try {
        Ops::syncConfig();
        if ($changed) {
            try {
                Ops::request('check');
                App::flash('Opgeslagen. Er wordt gezocht naar de nieuwste versie in het kanaal ' . Ops::CHANNELS[$ch] . '.');
            } catch (\Throwable $e) {
                App::flash('Opgeslagen. Klik op Nu controleren om de versies van het nieuwe kanaal op te halen.');
            }
        } else {
            App::flash('Opgeslagen.');
        }
    } catch (\Throwable $e) {
        App::flash('Opgeslagen in het portal, maar niet doorgegeven aan de server: ' . $e->getMessage(), 'warn');
    }
    redirect('/updates');
});

// ====================================================================== backup
function backup_list(): array
{
    try {
        return App::agent()->call('backup/list', null, 20)['items'] ?? [];
    } catch (\Throwable $e) {
        App::flash('Backups ophalen mislukt: ' . $e->getMessage(), 'err');
        return [];
    }
}
// ====================================================================== netwerkscan
// ====================================================================== installaties (rzpki deploy)
// ====================================================================== SSH-certificaten
route('GET', '/ssh/(user|host)_ca\.pub', function (string $t) {
    $k = App::setting("ssh_{$t}_ca");
    if ($k === '') {
        throw new HttpError(404, 'De SSH-CA staat niet aan');
    }
    header('Cache-Control: public, max-age=3600');
    App::download($k . "\n", "rzpki_{$t}_ca.pub", 'text/plain');
});
route('GET', '/ssh', function () {
    $u = App::require();
    $res = $_SESSION['ssh_result'] ?? null;
    unset($_SESSION['ssh_result']);
    App::view('ssh', ['res' => $res, 'list' => Ssh::list($u['role'] === 'admin' ? null : $u['username'])]);
});
route('POST', '/ssh/enable', function () {
    App::checkCsrf();
    $u = App::require('admin');
    @set_time_limit(600);
    try {
        Ssh::enable($u['username']);
        App::flash('De SSH-CA staat aan. Zet de user-CA op je servers en de host-CA bij je clients (zie hieronder).');
    } catch (\Throwable $e) {
        App::flash('SSH-CA aanzetten mislukt: ' . $e->getMessage(), 'err');
    }
    redirect('/ssh');
});
route('POST', '/ssh/settings', function () {
    App::checkCsrf();
    $u = App::require('admin');
    $n = ['ssh_user_hours' => (int)post('ssh_user_hours'), 'ssh_user_max_hours' => (int)post('ssh_user_max_hours'),
        'ssh_host_days' => (int)post('ssh_host_days'), 'ssh_host_max_days' => (int)post('ssh_host_max_days')];
    if ($n['ssh_user_max_hours'] < 1 || $n['ssh_user_max_hours'] > 8760 || $n['ssh_user_hours'] < 1 || $n['ssh_user_hours'] > $n['ssh_user_max_hours']
        || $n['ssh_host_max_days'] < 1 || $n['ssh_host_max_days'] > 3650 || $n['ssh_host_days'] < 1 || $n['ssh_host_days'] > $n['ssh_host_max_days']) {
        App::flash('Ongeldige geldigheid: standaard moet tussen 1 en het maximum liggen (gebruikers max. 8760 uur, hosts max. 3650 dagen).', 'err');
        redirect('/ssh#instellingen');
    }
    App::saveSettings(array_map('strval', $n));
    try {
        Ssh::reconfigure();
        App::flash('Geldigheid opgeslagen en step-ca bijgewerkt.');
    } catch (\Throwable $e) {
        App::flash('Opgeslagen, maar step-ca bijwerken mislukte: ' . $e->getMessage(), 'err');
    }
    App::audit('ssh_settings', json_encode($n), $u['username']);
    redirect('/ssh#instellingen');
});
route('POST', '/ssh/(user|host)', function (string $type) {
    App::checkCsrf();
    $u = App::require();
    try {
        $r = $type === 'user'
            ? Ssh::issueUser($u, (string)($_POST['public_key'] ?? ''), post('principals'), (int)post('hours'), 'portal')
            : Ssh::issueHost($u, (string)($_POST['public_key'] ?? ''), post('hostnames'), (int)post('days'), 'portal');
        $_SESSION['ssh_result'] = $r;
    } catch (HttpError $e) {
        App::flash($e->getMessage(), 'err');
        $_SESSION['ssh_form'] = ['type' => $type, 'public_key' => mb_substr((string)($_POST['public_key'] ?? ''), 0, 4000),
            'principals' => post('principals'), 'hostnames' => post('hostnames')];
    }
    redirect('/ssh#' . $type);
});
route('POST', '/api/v1/ssh/(user|host)', function (string $type) {
    [$u] = apiUser();
    $b = json_decode((string)file_get_contents('php://input'), true) ?: [];
    $pr = is_array($b['principals'] ?? null) ? implode(',', $b['principals']) : (string)($b['principals'] ?? '');
    $hn = is_array($b['hostnames'] ?? null) ? implode(',', $b['hostnames']) : (string)($b['hostnames'] ?? '');
    $r = $type === 'user'
        ? Ssh::issueUser($u, (string)($b['public_key'] ?? ''), $pr, (int)($b['hours'] ?? 0), 'api')
        : Ssh::issueHost($u, (string)($b['public_key'] ?? ''), $hn, (int)($b['days'] ?? 0), 'api');
    App::json(['certificate' => $r['cert'], 'valid_before' => date('c', $r['valid_before']), 'principals' => $r['principals'],
        'key_id' => $r['key_id'], 'user_ca' => App::setting('ssh_user_ca'), 'host_ca' => App::setting('ssh_host_ca')], 201);
});
route('GET', '/api/v1/ssh', function () {
    apiUser();
    App::json(['enabled' => Ssh::enabled(), 'user_ca' => App::setting('ssh_user_ca'), 'host_ca' => App::setting('ssh_host_ca'),
        'user_hours' => (int)App::setting('ssh_user_hours'), 'user_max_hours' => (int)App::setting('ssh_user_max_hours'),
        'host_days' => (int)App::setting('ssh_host_days'), 'host_pattern' => Ssh::hostPattern()]);
});

route('GET', '/deployments', function () {
    $u = App::require();
    $admin = $u['role'] === 'admin';
    $g = fn(string $k, int $max = 255) => mb_substr(trim((string)($_GET[$k] ?? '')), 0, $max);
    $f = ['profile' => $g('profile', 16), 'container' => $g('container', 64), 'name' => $g('name', 64), 'cn' => strtolower($g('cn')),
        'sans' => $g('sans', 500), 'template' => $g('template', 16) ?: 'web', 'dir' => $g('dir', 255), 'port' => $g('port', 5), 'verify' => $g('verify')];
    $from = null;
    if ($admin && ctype_digit($g('from', 10))) {
        $st = App::$db->prepare('SELECT * FROM endpoints WHERE id = ?');
        $st->execute([(int)$g('from', 10)]);
        $from = $st->fetch() ?: null;
        if ($from) {
            $f['cn'] = $f['cn'] ?: strtolower(filter_var($from['host'], FILTER_VALIDATE_IP) && $from['name'] ? $from['name'] : $from['host']);
            $f['profile'] = $f['profile'] ?: Deployments::guessByPort((int)$from['port']);
            if ($f['profile'] !== '' && $f['container'] === '') {
                $f['container'] = $f['profile'];
            }
        }
    }
    if (!isset(Deployments::PROFILES[$f['profile']])) {
        $f['profile'] = '';
    }
    $tpls = array_filter(Templates::forUser($u), fn($t) => $t['key_source'] !== 'portal' && in_array('serverAuth', $t['eku'], true));
    App::view('deployments', ['list' => Deployments::all($admin ? null : $u['username']), 'admin' => $admin, 'f' => $f, 'from' => $from,
        'tpls' => $tpls, 'cmd' => $f['profile'] !== '' ? Deployments::command($f) : '']);
});
route('POST', '/deployments/(\d+)/delete', function (string $id) {
    App::checkCsrf();
    $u = App::require();
    $d = Deployments::get((int)$id) ?? throw new HttpError(404, 'Niet gevonden');
    if ($d['username'] !== $u['username'] && $u['role'] !== 'admin') {
        throw new HttpError(404, 'Niet gevonden');
    }
    App::$db->prepare('DELETE FROM deployments WHERE id = ?')->execute([(int)$id]);
    App::audit('deploy_removed', "{$d['name']} op {$d['host']} (uit de lijst)");
    App::flash("{$d['name']} op {$d['host']} is uit de lijst gehaald. Draait de timer daar nog, dan verschijnt hij bij de volgende run weer; zet hem uit met: rzpki deploy remove {$d['name']}");
    redirect('/deployments');
});
route('GET', '/network', function () {
    App::require('admin');
    $agentErr = '';
    try {
        $st = Network::status();
    } catch (\Throwable $e) {
        $st = [];
        $agentErr = $e->getMessage();
    }
    $list = Network::list();
    $f = $_GET['f'] ?? '';
    $shown = array_values(array_filter($list, fn($e) => match ($f) {
        'problems' => !$e['ignored'] && $e['sev'] !== 'ok', 'expiring' => !$e['ignored'] && $e['days'] !== null && $e['days'] < 30,
        'ignored' => (bool)$e['ignored'], default => true,
    }));
    App::view('network', ['st' => $st, 'agentErr' => $agentErr, 'list' => $shown, 'sum' => Network::summary($list), 'f' => $f, 'deps' => Deployments::all(),
        'old' => $_SESSION['network_old'] ?? []]);
});
route('GET', '/network/status', function () {
    App::require('admin');
    try {
        App::json(Network::status());
    } catch (\Throwable $e) {
        App::json(['error' => $e->getMessage()], 500);
    }
});
route('POST', '/network/settings', function () {
    $u = App::require('admin');
    App::checkCsrf();
    unset($_SESSION['network_old']);
    $targets = str_replace("\r", '', substr(post('scan_targets'), 0, 4000));
    $ports = post('scan_ports');
    $errors = [];
    foreach (Network::targets($targets) as $t) {
        if ($b = Network::badTarget($t)) {
            $errors[] = $b;
        }
    }
    $pl = Network::ports($ports);
    if (!$pl) {
        $errors[] = 'Vul minstens één poort in.';
    } elseif (count($pl) > 64) {
        $errors[] = 'Maximaal 64 poorten.';
    }
    $auto = post('scan_auto');
    $time = post('scan_time');
    if (!preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', $time)) {
        $errors[] = 'Tijd: gebruik uu:mm.';
    }
    if ($errors) {
        foreach ($errors as $e) {
            App::flash($e, 'err');
        }
        $_SESSION['network_old'] = ['scan_targets' => $targets, 'scan_ports' => $ports];
        redirect('/network#instellingen');
    }
    App::saveSettings(['scan_targets' => $targets, 'scan_ports' => implode(', ', $pl),
        'scan_auto' => isset(Network::AUTO[$auto]) ? $auto : '', 'scan_time' => $time]);
    App::audit('network_settings', json_encode(['targets' => $targets, 'ports' => $pl, 'auto' => $auto, 'time' => $time]));
    if (($_POST['go'] ?? '') === 'scan') {
        try {
            Network::start($u['username']);
            App::flash('Instellingen opgeslagen. De scan is gestart.');
        } catch (HttpError $e) {
            App::flash($e->getMessage(), 'err');
        }
    } else {
        App::flash('Instellingen opgeslagen.');
    }
    redirect('/network');
});
route('POST', '/network/scan', function () {
    $u = App::require('admin');
    App::checkCsrf();
    try {
        Network::start($u['username']);
        App::flash('De scan is gestart.');
    } catch (HttpError $e) {
        App::flash($e->getMessage(), 'err');
    }
    redirect('/network');
});
route('POST', '/network/(\d+)/(ignore|unignore|delete)', function (string $id, string $act) {
    App::require('admin');
    App::checkCsrf();
    $row = App::$db->prepare('SELECT host, port FROM endpoints WHERE id = ?');
    $row->execute([(int)$id]);
    $e = $row->fetch() ?: throw new HttpError(404, 'Niet gevonden');
    if ($act === 'delete') {
        App::$db->prepare('DELETE FROM endpoints WHERE id = ?')->execute([(int)$id]);
        App::flash("{$e['host']}:{$e['port']} verwijderd uit de lijst. Bij een volgende scan komt hij terug als hij nog bestaat.");
    } else {
        App::$db->prepare('UPDATE endpoints SET ignored = ? WHERE id = ?')->execute([$act === 'ignore' ? 1 : 0, (int)$id]);
        App::flash($act === 'ignore' ? "{$e['host']}:{$e['port']} wordt genegeerd (geen meldingen)." : "{$e['host']}:{$e['port']} wordt weer gevolgd.");
    }
    App::audit('network_' . $act, "{$e['host']}:{$e['port']}");
    redirect('/network' . (isset($_POST['f']) ? '?f=' . urlencode(post('f')) : ''));
});

route('GET', '/backup', function () {
    App::require('admin');
    try {
        $key = App::agent()->call('backup/key', null, 10);
    } catch (\Throwable $e) {
        $key = ['fp' => '', 'pending_fp' => '', 'error' => $e->getMessage()];
    }
    App::view('backup', ['ops' => Ops::status(true, (string)($_GET['log'] ?? '')), 'key' => $key, 'items' => backup_list(), 'target' => Ops::target()]);
});
route('POST', '/backup/key/new', function () {
    App::checkCsrf();
    $u = App::require('admin');
    Ops::confirm($u);
    $r = App::agent()->call('backup/newkey', []);
    App::audit('backup_key_new', 'nieuwe herstelcode gemaakt (nog niet bevestigd) ' . $r['fp']);
    header('Cache-Control: no-store');
    App::view('backup_key', ['recovery' => $r['code'], 'fp' => $r['fp']]);
});
route('POST', '/backup/key/confirm', function () {
    App::checkCsrf();
    App::require('admin');
    try {
        $r = App::agent()->call('backup/confirm', ['code' => post('code')]);
    } catch (HttpError $e) {
        App::flash($e->getMessage(), 'err');
        App::view('backup_key', ['recovery' => null, 'fp' => '']);
    }
    App::saveSettings(['backup_fp' => $r['fp']]);
    App::audit('backup_key_active', $r['fp']);
    App::flash('De herstelsleutel is actief (' . $r['fp'] . '). Nieuwe backups zijn alleen met deze code terug te zetten; '
        . 'oude backups nog met de vorige code. Maak nu een eerste backup.');
    redirect('/backup');
});
route('POST', '/backup/key/discard', function () {
    App::checkCsrf();
    App::require('admin');
    App::agent()->call('backup/discard', []);
    redirect('/backup');
});
route('POST', '/backup/now', function () {
    App::checkCsrf();
    App::require('admin');
    Ops::request('backup', ['type' => post('type') === 'db' ? 'db' : 'full', 'label' => 'handmatig']);
    App::flash('Backup wordt gemaakt; de lijst ververst vanzelf als hij klaar is.');
    redirect('/backup');
});
route('POST', '/backup/schedule', function () {
    App::checkCsrf();
    App::require('admin');
    $t = post('backup_time');
    if (!preg_match('/^([01]\d|2[0-3]):[0-5]\d$/', $t)) {
        throw new HttpError(400, 'Tijd moet UU:MM zijn, bijv. 02:15.');
    }
    $keep = max(1, min(365, (int)post('backup_keep')));
    $keepL = max(1, min(100, (int)post('backup_keep_local')));
    App::saveSettings(['backup_auto' => isset($_POST['backup_auto']) ? '1' : '0', 'backup_time' => $t,
        'backup_freq' => post('backup_freq') === 'weekly' ? 'weekly' : 'daily', 'backup_weekday' => (string)max(1, min(7, (int)post('backup_weekday'))),
        'backup_type' => post('backup_type') === 'db' ? 'db' : 'full', 'backup_keep' => (string)$keep, 'backup_keep_local' => (string)$keepL]);
    App::audit('backup_schedule', json_encode(array_intersect_key($_POST, array_flip(['backup_auto', 'backup_time', 'backup_freq', 'backup_weekday', 'backup_type', 'backup_keep', 'backup_keep_local']))));
    Ops::syncConfig();
    App::flash('Planning opgeslagen.');
    redirect('/backup#planning');
});
route('POST', '/backup/target', function () {
    App::checkCsrf();
    App::require('admin');
    $old = Ops::target();
    $type = post('type');
    if (!isset(Ops::TARGETS[$type])) {
        throw new HttpError(400, 'Kies een doellocatie.');
    }
    $t = ['type' => $type, 'path' => post('path'), 'host' => post('host'), 'share' => post('share'), 'port' => (int)post('port'),
        'user' => post('user'), 'domain' => post('domain'), 'remote_dir' => trim(post('remote_dir'), '/'), 'pass' => $old['pass']];
    $pw = (string)($_POST['pass'] ?? '');
    if ($pw !== '') {
        $t['pass'] = App::seal($pw);
    }
    $prev = App::setting('backup_target');
    App::saveSettings(['backup_target' => json_encode($t)]);
    try {
        Ops::syncConfig();
    } catch (HttpError $e) {
        App::saveSettings(['backup_target' => $prev]);
        App::flash('Niet opgeslagen: ' . $e->getMessage(), 'err');
        redirect('/backup#locatie');
    }
    $log = $t;
    unset($log['pass']);
    App::audit('backup_target', json_encode($log));
    if (post('go') === 'test' && $type !== 'none') {
        Ops::request('test-target');
        App::flash('Opgeslagen. De doellocatie wordt getest…');
    } else {
        App::flash('Doellocatie opgeslagen.');
    }
    redirect('/backup#locatie');
});
route('POST', '/backup/sshkey', function () {
    App::checkCsrf();
    App::require('admin');
    App::agent()->call('ops/sshkey', ['renew' => post('renew') === '1']);
    redirect('/backup#locatie');
});
route('POST', '/backup/remote', function () {
    App::checkCsrf();
    App::require('admin');
    Ops::request('list-remote');
    redirect('/backup#remote');
});
route('POST', '/backup/fetch', function () {
    App::checkCsrf();
    App::require('admin');
    Ops::request('fetch', ['name' => post('name')]);
    App::flash('Backup wordt opgehaald naar de server…');
    redirect('/backup#remote');
});
route('POST', '/backup/upload', function () {
    App::checkCsrf();
    App::require('admin');
    $f = $_FILES['file'] ?? null;
    if (!$f || $f['error'] !== UPLOAD_ERR_OK || !is_uploaded_file($f['tmp_name'])) {
        throw new HttpError(400, 'Kies een backupbestand (.rzbak). Te groot? Zet het bestand dan met de hand in de backupmap.');
    }
    $r = App::agent()->upload('backup/upload?name=' . rawurlencode(basename((string)$f['name'])), $f['tmp_name']);
    App::audit('backup_uploaded', $r['name']);
    App::flash('Backup geüpload als ' . $r['name'] . '.');
    redirect('/backup');
});
route('GET', '/backup/download/([A-Za-z0-9._-]+\.rzbak)', function (string $name) {
    App::require('admin');
    $it = current(array_filter(backup_list(), fn($i) => $i['name'] === $name)) ?: throw new HttpError(404, 'Backup niet gevonden');
    App::audit('backup_downloaded', $name);
    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="' . $name . '"');
    header('Content-Length: ' . (int)$it['size']);
    App::agent()->passthru('backup/download?name=' . rawurlencode($name));
    exit;
});
route('POST', '/backup/delete', function () {
    App::checkCsrf();
    App::require('admin');
    App::agent()->call('backup/delete', ['name' => post('name')]);
    App::audit('backup_deleted', post('name'));
    App::flash('Backup verwijderd.');
    redirect('/backup');
});
route('GET', '/backup/restore/([A-Za-z0-9._-]+\.rzbak)', function (string $name) {
    App::require('admin');
    $it = current(array_filter(backup_list(), fn($i) => $i['name'] === $name)) ?: throw new HttpError(404, 'Backup niet gevonden');
    $since = (int)($it['header']['created'] ?? 0);
    $st = App::$db->prepare("SELECT COUNT(*) FROM requests WHERE status = 'issued' AND decided_at > ?");
    $st->execute([$since]);
    $newCerts = (int)$st->fetchColumn();
    $st = App::$db->prepare("SELECT COUNT(*) FROM audit WHERE action LIKE '%revoke%' AND ts > ?");
    $st->execute([$since]);
    App::view('backup_restore', ['it' => $it, 'newCerts' => $newCerts, 'newRevokes' => (int)$st->fetchColumn()]);
});
route('POST', '/backup/restore/([A-Za-z0-9._-]+\.rzbak)', function (string $name) {
    App::checkCsrf();
    $u = App::require('admin');
    Ops::confirm($u);
    $type = post('type') === 'full' ? 'full' : 'db';
    $code = (string)($_POST['code'] ?? '');
    App::agent()->call('backup/check', ['name' => $name, 'code' => $code], 20);
    App::audit('backup_restore', "$name ($type)" . (isset($_POST['keep']) ? ' met behoud van recente intrekkingen' : ''));
    $r = App::agent()->call('backup/restore', ['name' => $name, 'code' => $code, 'type' => $type, 'keep' => isset($_POST['keep'])], 20);
    redirect('/maintenance?job=' . $r['job']);
});

// ====================================================================== dispatch
try {
    // Tijdens een update of herstel: geen database gebruiken, alleen de onderhoudspagina
    if ($path === '/maintenance/status') {
        maintenance_status();
    }
    $maint = Ops::maintenance();
    if ($path === '/maintenance' || ($maint !== null && $path !== '/healthz')) {
        if ($path === '/maintenance' && $maint === null && !isset($_GET['job'])) {
            redirect('/');
        }
        if ($isApi) {
            http_response_code(503);
            header('Retry-After: 30');
            echo json_encode(['error' => 'Onderhoud bezig (' . ($maint['title'] ?? 'update') . '); probeer het zo opnieuw.']);
            exit;
        }
        maintenance_page($maint);
    }
    App::boot();
    Pki::renewPortalCertIfDue();
    try {
        KeyVault::purgeExpired();
    } catch (\Throwable $e) {
        error_log('sleutels opruimen: ' . $e->getMessage());
    }
    if (!$isApi) {
        App::startSession();
    }
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: same-origin');
    header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:");
    // Poort 80: alleen publieke CA-bestanden
    if (empty($_SERVER['HTTPS']) && !preg_match('#^/(ca|crl)(/|$)|^/healthz$#', $path) && getenv('RZPKI_FORCE_HTTPS') !== '0') {
        redirect('https://' . preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? App::setting('fqdn')) . ($_SERVER['REQUEST_URI'] ?? '/'));
    }
    if (!$isApi && App::userCount() === 0 && $path !== '/setup' && $path !== '/healthz' && !preg_match('#^/(ca|crl)(/|$)#', $path)) {
        redirect('/setup');
    }
    foreach ($routes as [$m, $re, $h]) {
        if ($m === $method && preg_match($re, $path, $mm)) {
            $h(...array_slice($mm, 1));
            exit;
        }
    }
    throw new HttpError(404, 'Pagina niet gevonden');
} catch (Redirect $r) {
    redirect($r->to);
} catch (HttpError $e) {
    if ($isApi) {
        App::json(['error' => $e->getMessage()], $e->status);
    }
    App::view('error', ['error' => $e->getMessage()], $e->status);
} catch (\Throwable $e) {
    error_log((string)$e);
    if ($isApi) {
        App::json(['error' => $e->getMessage()], 500);
    }
    if (isset(App::$db)) {
        App::view('error', ['error' => $e->getMessage()], 500);
    }
    http_response_code(500);
    echo 'Interne fout: ' . htmlspecialchars($e->getMessage());
}
