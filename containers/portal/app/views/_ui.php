<?php
namespace RzPKI;

/** Kleine view-helpers */
function csrf_field(): string
{
    return '<input type="hidden" name="_token" value="' . e(App::csrf()) . '">';
}

function status_pill(string $st): string
{
    [$cls, $label] = match ($st) {
        'valid', 'issued' => ['p-ok', $st === 'valid' ? 'Geldig' : 'Uitgegeven'],
        'pending' => ['p-warn', 'Pending'],
        'revoked', 'rejected', 'failed' => ['p-err', ['revoked' => 'Ingetrokken', 'rejected' => 'Afgewezen', 'failed' => 'Mislukt'][$st]],
        'expired' => ['p-mute', 'Verlopen'],
        'canceled' => ['p-mute', 'Geannuleerd'],
        'running' => ['p-ok', 'Draait'],
        'exited', 'stopped', 'created' => ['p-mute', 'Uit'],
        'absent' => ['p-mute', 'Niet geïnstalleerd'],
        default => ['p-mute', $st],
    };
    return "<span class=\"pill $cls\">" . e($label) . '</span>';
}

function kind_label(string $k): string
{
    return Templates::label($k);
}

function san_list(array $s): string
{
    return e(implode(', ', array_merge($s['dns'] ?? [], $s['ip'] ?? [], $s['email'] ?? [])));
}

/** Invoer voor de root-sleutel: bestand kiezen of inhoud plakken. */
function vault_key_fields(bool $required = false): void
{
    echo '<label>Root-sleutel <span class="hint">het .key-bestand dat je bij de installatie hebt bewaard (ML-KEM-1024 + X25519)</span></label>'
        . '<input type="file" name="vault_key_file" accept=".key,.txt,.pem"' . '>'
        . '<details><summary class="small">of plak de inhoud</summary><textarea name="vault_key" class="mono" rows="6" '
        . 'placeholder="-----BEGIN RZPKI VAULT KEY-----"></textarea></details>'
        . ($required ? '<p class="small mute">De sleutel gaat alleen in het geheugen naar de root-container en wordt nergens opgeslagen.</p>' : '');
}

/** Upload/plakveld voor de kluissleutel van de sleutelkluis. */
function kv_key_fields(string $name = 'kv_key', string $label = 'Kluissleutel'): void
{
    echo '<label>' . e($label) . ' <span class="hint">het .key-bestand van de sleutelkluis · alleen in het geheugen gebruikt</span></label>'
        . '<input type="file" name="' . e($name) . '_file" accept=".key,.txt,.pem">'
        . '<details><summary class="small">of plak de inhoud</summary><textarea name="' . e($name) . '" class="mono" rows="6" '
        . 'placeholder="-----BEGIN RZPKI KEYVAULT KEY-----"></textarea></details>';
}

/**
 * Downloadpaneel met schuifjes ($mode: request, cert of bulk); staat binnen een <form>, app.js werkt "Je krijgt" bij.
 * $keyMode: '' (geen sleutel), owner (accountwachtwoord), legacy (downloadwachtwoord van een
 * oude aanvraag), vault (beheerder met kluissleutel), unlinked (sleutel bestaat maar is niet te openen).
 */
function download_panel(string $mode, string $name, string $keyMode = '', string $subtitle = '', ?array $tpl = null): void
{
    $s = App::settings();
    $hasKey = in_array($keyMode, ['owner', 'legacy', 'vault'], true);
    $def = ($tpl['dl'] ?? []) + Bundle::OPTIONS;
    $once = $hasKey && ($tpl['export'] ?? '') === 'once';
    $sw = function (string $k, string $title, string $sub, bool $badge = false) use ($def) {
        $on = !empty($def[$k]) ? ' checked' : '';
        echo '<label class="sw"><span class="t"><b>' . e($title) . ($badge ? ' <span class="once">eenmalig</span>' : '') . '</b><span>'
            . e($sub) . '</span></span><span class="tg"><input type="checkbox" name="' . $k . '" value="1" data-k="' . $k . '"' . $on
            . '><i></i></span></label>';
    };
    echo '<div class="dl" data-dl="' . e($mode) . '" data-name="' . e($name) . '" data-key="' . ($hasKey ? '1' : '0')
        . '" data-pref="rzpki-download' . ($tpl ? '-' . e($tpl['slug']) : '') . '">';
    echo '<div class="cols"><div><p class="sub">Wat</p>';
    $sw('crt', $mode === 'bulk' ? 'Certificaten' : 'Certificaat', $subtitle ?: 'het certificaat zelf');
    $sw('ica', 'Intermediate CA', $s['ica_cn'] . ' — servers sturen deze mee');
    $sw('root', 'Root CA', $s['root_cn'] . ' — meestal al op het apparaat');
    if ($hasKey) {
        $sw('key', $mode === 'bulk' ? 'Privésleutels' : 'Privésleutel', $mode === 'bulk'
            ? 'van je eigen certificaten die in de sleutelkluis staan'
            : ($once ? 'staat versleuteld klaar · na het downloaden van de server gewist' : 'staat versleuteld in de sleutelkluis · zo vaak als je wilt'), $once);
    }
    echo '</div><div><p class="sub">Formaat <span class="mute">(meerdere mag)</span></p>';
    $sw('pem', 'PEM', 'Linux, nginx, Apache, Home Assistant');
    $sw('pfx', 'PFX / PKCS#12', 'Windows, IIS — AES-256 (Server 2019+)');
    $sw('der', 'DER (.cer)', 'alleen certificaten — macOS, Java, apparaten');
    $sw('merge', 'PEM samenvoegen', 'één fullchain.pem in plaats van losse bestanden');
    echo '</div></div>';
    echo '<p class="sub" style="margin-top:14px">Je krijgt</p><ul class="files" data-files></ul>';
    echo '<p class="small err-c" data-dl-err hidden></p>';
    if ($keyMode === 'unlinked') {
        echo '<div class="flash warn" style="margin-top:12px">De privésleutel staat in de sleutelkluis, maar is niet meer aan je account gekoppeld '
            . '(je wachtwoord is door een beheerder opnieuw ingesteld). Vraag een beheerder om je sleutels opnieuw te koppelen.</div>';
    }
    if ($hasKey) {
        echo '<div data-keybox><div class="row" style="margin-top:12px"><div>';
        if ($keyMode === 'vault') {
            echo '<label>Kluissleutel <span class="hint">het .key-bestand van de sleutelkluis · wordt alleen in het geheugen gebruikt</span></label>'
                . '<input type="file" name="kv_key_file" accept=".key,.pem,.txt">';
        } elseif ($keyMode === 'legacy') {
            echo '<label>Downloadwachtwoord <span class="hint">gekozen bij deze (oude) aanvraag · daarna gaat de sleutel de kluis in en gebruik je je accountwachtwoord</span></label>'
                . '<input type="password" name="unlock_password" autocomplete="off">';
        } else {
            echo '<label>Je accountwachtwoord <span class="hint">ontgrendelt de sleutel · alleen in het geheugen ontsleuteld</span></label>'
                . '<input type="password" name="unlock_password" autocomplete="current-password">';
        }
        echo '</div><div data-keyenc><label>Sleutel als PEM</label><select name="keyenc" data-k="keyenc"><option value="0">onversleuteld (nginx, Home Assistant)</option>'
            . '<option value="1">versleuteld met een wachtwoord (PKCS#8)</option></select></div></div>';
        if ($once) {
            echo '<div class="flash warn" style="margin-top:10px"><b>Eenmalig:</b> dit template wist de sleutel direct na het downloaden van de server. '
                . 'Zet nu alle formaten aan die je nodig hebt.</div>';
        }
        echo '</div>';
    }
    echo '<div data-pfxpw hidden><div class="row" style="margin-top:12px"><div><label><span data-pwlabel>PFX-wachtwoord</span> '
        . '<span class="hint" data-pwhint data-opt="optioneel; leeg = zonder wachtwoord" data-req="verplicht met sleutel · min. 8 tekens">optioneel; leeg = zonder wachtwoord</span></label>'
        . '<input type="password" name="pfx_password" autocomplete="new-password"></div><div></div></div></div>';
    echo '</div>';
}

/** Bevestigingsvelden voor ingrijpende acties (wachtwoord, plus authenticator-code als die aan staat). */
function confirm_fields(array $user): void
{
    $totp = Mfa::status($user['username'])['totp']; ?>
  <div class="row">
    <div><label>Je wachtwoord <span class="hint">ter bevestiging</span></label><input type="password" name="confirm_password" autocomplete="current-password" required></div>
    <?php if ($totp): ?><div><label>Code uit je authenticator-app</label><input type="text" name="confirm_totp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" required></div><?php else: ?><div></div><?php endif; ?>
  </div>
<?php }

/** Live status van de update/backup-helper (ververst zichzelf zolang er iets loopt). */
function ops_live(array $ops, array $only, string $base): void
{
    $st = $ops['status'] ?? [];
    $mine = in_array($st['op'] ?? '', $only, true);
    $running = ($st['state'] ?? '') === 'running' || !empty($ops['pending']);
    if (!$mine && !$running) {
        return;
    }
    [$lbl, $cls] = Ops::STATES[$st['state'] ?? ''] ?? ['wacht', 'p-mute']; ?>
<div class="card" id="ops-live" data-running="<?= $running ? '1' : '0' ?>">
  <h2><?= e(Ops::OPS[$st['op'] ?? ''] ?? 'Opdracht') ?> <span class="pill <?= $cls ?>"><?= !empty($ops['pending']) && ($st['state'] ?? '') !== 'running' ? 'wordt gestart' : e($lbl) ?></span>
    <span class="small mute"><?= fmt_ts((int)($st['started'] ?? 0)) ?><?= !empty($st['by']) ? ' · ' . e($st['by']) : '' ?></span></h2>
  <p id="ops-step"><?= e(($st['state'] ?? '') === 'running' ? ($st['step'] ?? '') : ($st['msg'] ?? '')) ?></p>
  <?php if (!empty($ops['log'])): ?><details<?= ($st['state'] ?? '') === 'failed' || ($st['state'] ?? '') === 'rolled_back' ? ' open' : '' ?>><summary class="small">Log</summary><pre class="logs" id="ops-log"><?= e($ops['log']) ?></pre></details><?php endif; ?>
</div>
<?php }

function ops_history(array $ops, array $only, string $base): void
{
    $h = array_values(array_filter($ops['history'] ?? [], fn($x) => in_array($x['op'] ?? '', $only, true)));
    if (!$h) {
        return;
    } ?>
<div class="card"><h2>Geschiedenis</h2><div class="tbl"><table>
<tr><th>Wanneer</th><th>Wat</th><th>Resultaat</th><th>Door</th><th></th></tr>
<?php foreach (array_slice($h, 0, 15) as $x): [$lbl, $cls] = Ops::STATES[$x['state'] ?? ''] ?? ['?', 'p-mute']; ?>
<tr><td class="small" style="white-space:nowrap"><?= fmt_ts((int)($x['started'] ?? 0)) ?></td><td class="small"><?= e(Ops::OPS[$x['op']] ?? $x['op']) ?></td>
  <td class="small"><span class="pill <?= $cls ?>"><?= e($lbl) ?></span> <?= e($x['msg'] ?? '') ?></td><td class="small"><?= e($x['by'] ?? '') ?></td>
  <td class="small"><?php if (preg_match('/^[0-9]{8}-[0-9]{6}-[0-9a-f]{12}$|^auto-/', (string)($x['id'] ?? ''))): ?><a href="<?= $base ?>?log=<?= e($x['id']) ?>#ops-live">log</a><?php endif; ?></td></tr>
<?php endforeach; ?>
</table></div></div>
<?php }

/** Tijdlijn van een aanvraag/certificaat uit de auditlog. */
function timeline_box(array $events): void
{
    if (!$events) {
        return;
    }
    echo '<div class="card"><h2>Tijdlijn</h2><ol class="timeline">';
    foreach ($events as $ev) {
        echo '<li><span class="small mute">' . e(fmt_ts((int)$ev['ts'])) . '</span> <strong>' . e($ev['label']) . '</strong>'
            . ($ev['username'] !== '' ? ' <span class="small">door ' . e($ev['username']) . '</span>' : '')
            . ($ev['extra'] !== '' ? '<div class="small mute">' . e($ev['extra']) . '</div>' : '') . '</li>';
    }
    echo '</ol></div>';
}

/** Vernieuwen met één klik (zelfde namen, template en geldigheid). */
function renew_box(array $r, ?array $tpl, array $user, array $renewals = []): void
{
    $canNew = !$tpl || $tpl['key_source'] !== 'csr';
    echo '<div class="card" id="vernieuwen"><h2>Vernieuwen</h2>';
    if ($renewals) {
        echo '<p class="small">Al vernieuwd: ';
        echo implode(', ', array_map(fn($x) => '<a href="/requests/' . (int)$x['id'] . '">#' . (int)$x['id'] . '</a> ' . status_pill($x['status']), $renewals));
        echo '</p>';
    }
    echo '<p class="mute">Vraagt een nieuw certificaat aan met dezelfde namen, hetzelfde template en dezelfde geldigheid. Moet dit template worden goedgekeurd, dan gaat de vernieuwing ook langs een goedkeurder. Het oude certificaat blijft geldig tot de verloopdatum.</p>';
    $confirm = $renewals ? ' data-confirm="' . e('Deze aanvraag is al vernieuwd (#' . (int)end($renewals)['id'] . '). Toch nog een keer vernieuwen?') . '"' : '';
    echo '<form method="post" action="/requests/' . (int)$r['id'] . '/renew"' . $confirm . '>' . csrf_field();
    if ($canNew) {
        echo '<label class="check"><input type="radio" name="mode" value="new" checked> Nieuwe sleutel laten maken (aanbevolen)</label>';
    }
    echo '<label class="check"><input type="radio" name="mode" value="reuse"' . ($canNew ? '' : ' checked') . '> Zelfde sleutel houden (de bestaande CSR opnieuw laten tekenen)</label>';
    if ($canNew && empty($user['uk_pub']) && $r['requester'] === $user['username']) {
        echo '<div><label>Accountwachtwoord</label><input type="password" name="account_password" autocomplete="current-password"><div class="hint">Alleen nodig bij een nieuwe sleutel: daarmee wordt je persoonlijke sleutelslot gemaakt.</div></div>';
    }
    echo '<div class="actions"><button class="primary">Vernieuwen</button></div></form></div>';
}

/** Installatiehulp: per apparaat de stappen, met de bestandsnamen uit de download. */
function deploy_help(string $name, string $fqdn): void
{
    $n = e($name);
    $f = fn(string $ext) => '<code>' . $n . $ext . '</code>';
    $fc = $f('.fullchain.pem');
    $key = $f('.key.pem');
    $crt = $f('.crt.pem');
    $root = 'https://' . e($fqdn) . '/ca/root.pem';
    $p = [
        'pve' => ['Proxmox VE', "<ol><li>Download {$fc} en {$key} (PEM, met intermediate).</li>
            <li>Web: <em>Datacenter → node → Systeem → Certificaten → Eigen certificaat uploaden</em>. Plak de sleutel en de volledige keten.</li>
            <li>Of op de node zelf:</li></ol><pre>pvenode cert set {$n}.fullchain.pem {$n}.key.pem --force 1 --restart 1</pre>
            <p class=\"small mute\">Liever automatisch? Gebruik ACME (zie ACME &amp; CLI); vergeet dan niet <code>pvenode config set --acme domains=…</code>.</p>"],
        'pbs' => ['Proxmox Backup Server', "<ol><li>Web: <em>Configuratie → Certificaten → Eigen certificaat uploaden</em>, met {$key} en {$fc}.</li>
            <li>Of via SSH:</li></ol><pre>cp {$n}.fullchain.pem /etc/proxmox-backup/proxy.pem
cp {$n}.key.pem /etc/proxmox-backup/proxy.key
chown root:backup /etc/proxmox-backup/proxy.*; chmod 640 /etc/proxmox-backup/proxy.*
systemctl reload proxmox-backup-proxy</pre>"],
        'truenas' => ['TrueNAS', "<ol><li><em>Credentials → Certificates → Certificates → Add</em>, type <em>Import Certificate</em>.</li>
            <li>Plak bij <em>Certificate</em> de inhoud van {$fc} en bij <em>Private Key</em> die van {$key}.</li>
            <li><em>System → General Settings → GUI → Settings</em>: kies het certificaat bij <em>GUI SSL Certificate</em> en sla op (de webinterface herstart).</li></ol>"],
        'adguard' => ['AdGuard Home', "<ol><li><em>Instellingen → Versleutelingsinstellingen</em>: zet versleuteling aan, vul de servernaam in ({$n}).</li>
            <li>Plak bij <em>Certificaten</em> de inhoud van {$fc} en bij <em>Privésleutel</em> die van {$key} (of geef de paden op).</li>
            <li>Meldt AdGuard \"Certificaatketen is ongeldig\"? Dan vertrouwt de host of container de root nog niet:</li></ol>
            <pre># Rocky/RHEL-host
curl -fsSL {$root} -o /etc/pki/ca-trust/source/anchors/rzpki-root.pem &amp;&amp; update-ca-trust
# Debian/Ubuntu-host
curl -fsSL {$root} -o /usr/local/share/ca-certificates/rzpki-root.crt &amp;&amp; update-ca-certificates
# Podman/Docker-container: koppel de root erin, bijv. -v /opt/adguard/ca/rzpki-root.pem:/etc/ssl/certs/rzpki-root.pem:ro,Z</pre>"],
        'unifios' => ['UniFi OS (UDM, UCG, Cloud Key)', "<p>Er is geen uploadknop; via SSH (instellingen → Console → SSH aan):</p>
            <pre>scp {$n}.fullchain.pem root@CONSOLE:/data/unifi-core/config/unifi-core.crt
scp {$n}.key.pem       root@CONSOLE:/data/unifi-core/config/unifi-core.key
ssh root@CONSOLE systemctl restart unifi-core</pre><p class=\"small mute\">Een firmware-update kan dit terugzetten; controleer het na een update (de netwerkscan ziet het).</p>"],
        'unifi' => ['UniFi Network (zelf gehost)', "<pre>openssl pkcs12 -export -in {$n}.fullchain.pem -inkey {$n}.key.pem -name unifi -out unifi.p12 -password pass:aircontrolenterprise
KS=/usr/lib/unifi/data/keystore     # Docker: /config/data/keystore
cp \$KS \$KS.bak
keytool -delete -alias unifi -keystore \$KS -storepass aircontrolenterprise
keytool -importkeystore -srckeystore unifi.p12 -srcstoretype PKCS12 -srcstorepass aircontrolenterprise \\
  -destkeystore \$KS -deststorepass aircontrolenterprise -destkeypass aircontrolenterprise -alias unifi -noprompt
systemctl restart unifi   # of: herstart de container</pre>"],
        'auto' => ['SABnzbd, Sonarr, Radarr, qBittorrent, Jellyfin … (automatisch)', "<p>Draait de app in Podman of Docker? Laat <code>rzpki deploy</code> het doen:
            die vraagt het certificaat aan, zet de bestanden in de configmap, past de instellingen van de app aan, herstart de container,
            controleert het resultaat en vernieuwt op tijd. <a href=\"/deployments?cn={$n}#commando\">Commando maken</a></p>"],
        'sab' => ['SABnzbd', "<p class=\"small\">Liever automatisch (ook vernieuwen)? Kies hierboven <em>automatisch</em>.</p><ol><li>Download met <em>PEM samenvoegen</em> uit, dan krijg je losse bestanden. Zet {$fc} en {$key} in de configmap van SABnzbd,
              bijv. <code>/config/certs/</code> in de container (Docker), <code>~/.sabnzbd/certs/</code> (Linux) of <code>%LOCALAPPDATA%\\sabnzbd\\certs\\</code> (Windows).
              De gebruiker waaronder SABnzbd draait (in Docker: PUID) moet ze kunnen lezen.</li>
            <li><em>Config → General → Security</em>: <em>Enable HTTPS</em> aan, kies een aparte <em>HTTPS Port</em> (bijv. 9090) zodat http op 8080 blijft werken.</li>
            <li><em>HTTPS Certificate</em> = het <b>volledige pad</b> naar {$fc}, <em>HTTPS Key</em> = het volledige pad naar {$key}, <em>HTTPS Chain Certificates</em> leeg laten (de keten zit al in de fullchain).</li>
            <li>Opslaan en SABnzbd (de container) <b>herstarten</b>.</li></ol>
            <p class=\"small\">Let op: een bestandsnaam zonder pad zoekt SABnzbd in de map die op die pagina als <em>Default Base Folder</em> staat. Vindt hij het certificaat of de sleutel niet, dan maakt hij
            zonder melding een eigen zelfondertekend certificaat (<em>O=SABnzbd</em>) en schrijft dat op die plek weg; daarna blijft hij dat gebruiken. Zie je dat in je browser, kopieer dan je eigen bestanden opnieuw over die bestanden heen en herstart.</p>"],
        'ha' => ['Home Assistant', "<ol><li>Zet {$fc} en {$key} in <code>/ssl/</code> (bijv. met de Samba- of File editor-add-on).</li>
            <li>In <code>configuration.yaml</code>:</li></ol><pre>http:
  ssl_certificate: /ssl/{$n}.fullchain.pem
  ssl_key: /ssl/{$n}.key.pem</pre><p>Daarna Home Assistant herstarten. Gebruik je de NGINX-add-on, vul daar dezelfde bestandsnamen in.</p>"],
        'synology' => ['Synology DSM', "<ol><li><em>Configuratiescherm → Beveiliging → Certificaat → Toevoegen → Importeren</em>.</li>
            <li>Download met <em>PEM samenvoegen</em> uit. Privésleutel = {$key}, Certificaat = {$crt}, Tussencertificaat = <code>intermediate-ca.pem</code>.</li>
            <li><em>Instellingen</em> (zelfde scherm): koppel het certificaat aan DSM en de andere diensten.</li></ol>"],
        'npm' => ['Nginx Proxy Manager', "<ol><li><em>SSL Certificates → Add SSL Certificate → Custom</em>.</li>
            <li>Download met <em>PEM samenvoegen</em> uit. Certificate Key = {$key}, Certificate = {$crt}, Intermediate Certificate = <code>intermediate-ca.pem</code>.</li>
            <li>Kies het certificaat bij de proxy host (tab SSL).</li></ol>"],
        'linux' => ['Linux (nginx, Apache)', "<pre># nginx
ssl_certificate     /etc/ssl/{$n}.fullchain.pem;
ssl_certificate_key /etc/ssl/private/{$n}.key.pem;
# Apache 2.4.8+
SSLCertificateFile    /etc/ssl/{$n}.fullchain.pem
SSLCertificateKeyFile /etc/ssl/private/{$n}.key.pem

chmod 600 /etc/ssl/private/{$n}.key.pem
nginx -t &amp;&amp; systemctl reload nginx    # of: apachectl configtest &amp;&amp; systemctl reload httpd</pre>
            <p class=\"small mute\">Automatisch vernieuwen? Gebruik de rzpki-CLI of een ACME-client (zie ACME &amp; CLI).</p>"],
        'windows' => ['Windows (IIS, RDP)', "<p>Download de PFX (met intermediate) en importeer in een PowerShell als administrator:</p>
            <pre>\$c = Import-PfxCertificate -FilePath .\\{$n}.pfx -CertStoreLocation Cert:\\LocalMachine\\My -Password (Read-Host -AsSecureString \"PFX-wachtwoord\")
# IIS: Site → Bindingen → https → kies het certificaat
# RDP:
wmic /namespace:\\\\root\\cimv2\\TerminalServices PATH Win32_TSGeneralSetting Set SSLCertificateSHA1Hash=\"\$(\$c.Thumbprint)\"</pre>"],
    ];
    echo '<details class="card deploy" id="installeren"><summary>Installatiehulp: hoe zet ik dit certificaat op mijn apparaat?</summary>';
    echo '<p class="mute">Kies je apparaat. De bestandsnamen komen overeen met de download hierboven. Controleer het resultaat daarna op de pagina Netwerk.</p>';
    echo '<select data-deploy><option value="">Kies een apparaat…</option>';
    foreach ($p as $k => [$label]) {
        echo '<option value="' . $k . '">' . e($label) . '</option>';
    }
    echo '</select>';
    foreach ($p as $k => [$label, $html]) {
        echo '<div data-deploy-panel="' . $k . '" hidden><h3>' . e($label) . '</h3>' . $html . '</div>';
    }
    echo '</details>';
}

/** Eén korte melding (na een actie) in dezelfde stijl als de meldingen bovenaan. */
/** Installaties (rzpki deploy) van dit certificaat, of een link om er een te maken. */
function deploys_box(array $deploys, string $cn): void
{
    if (!$deploys) {
        echo '<p class="small mute">Automatisch installeren en vernieuwen op SABnzbd, Sonarr, Radarr, qBittorrent, Jellyfin en andere apps in Podman/Docker?'
            . ' <a href="/deployments?cn=' . e(urlencode($cn)) . '#commando">Maak een installatie met rzpki deploy</a>.</p>';
        return;
    }
    echo '<div class="card" id="installaties"><h2>Automatisch geïnstalleerd</h2><ul class="plain">';
    foreach ($deploys as $d) {
        [$l, $c] = Deployments::STATUS[$d['state']] ?? [$d['state'], 'p-mute'];
        echo '<li><span class="pill ' . $c . '">' . e($l) . '</span> <strong>' . e($d['name']) . '</strong> (' . e($d['title']) . ') op ' . e($d['host'])
            . ' <span class="small mute">· laatste melding ' . fmt_ts((int)$d['last_seen']) . ($d['message'] !== '' ? ' · ' . e($d['message']) : '') . '</span></li>';
    }
    echo '</ul><p class="small mute">rzpki deploy vernieuwt dit certificaat zelf na 2/3 van de looptijd. <a href="/deployments">Alle installaties</a></p></div>';
}

function flash_box(string $kind, string $msg): void
{
    $sev = in_array($kind, ['ok', 'warn', 'err'], true) ? $kind : 'info';
    $icons = ['ok' => '<circle cx="12" cy="12" r="9"/><path d="m8 12.5 2.8 2.8L16.5 9.5"/>',
        'warn' => '<path d="M10.3 3.9 2.4 17.6A2 2 0 0 0 4.1 20.6h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4.5M12 17v.01"/>',
        'err' => '<circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5M12 16.5v.01"/>', 'info' => '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5v.01"/>'];
    echo '<div class="flash alert a-' . $sev . '" role="' . ($sev === 'err' ? 'alert' : 'status') . '"><svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">' . $icons[$sev]
        . '</svg><div class="a-body"><span class="a-msg">' . e($msg) . '</span></div></div>';
}

/** Meldingen bovenaan een pagina: fout, waarschuwing of info, met icoon, uitleg en een knop. */
function alert_list(array $alerts): void
{
    if (!$alerts) {
        return;
    }
    $icons = [
        'err' => '<circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5M12 16.5v.01"/>',
        'warn' => '<path d="M10.3 3.9 2.4 17.6A2 2 0 0 0 4.1 20.6h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4.5M12 17v.01"/>',
        'info' => '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5v.01"/>',
        'ok' => '<circle cx="12" cy="12" r="9"/><path d="m8 12.5 2.8 2.8L16.5 9.5"/>',
    ];
    echo '<div class="alerts" role="status">';
    foreach ($alerts as $a) {
        $sev = isset($icons[$a['sev']]) ? $a['sev'] : 'info';
        echo '<div class="alert a-' . $sev . '"><svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">' . $icons[$sev] . '</svg>'
            . '<div class="a-body"><strong>' . e($a['title']) . '</strong>' . (($a['text'] ?? '') !== '' ? '<span>' . e($a['text']) . '</span>' : '') . '</div>'
            . (($a['href'] ?? '') !== '' ? '<a class="btn sm" href="' . e($a['href']) . '">' . e($a['action'] ?: 'Bekijken') . ' →</a>' : '')
            . '</div>';
    }
    echo '</div>';
}

/** Voorbeeld van de aanvraag (POST /request/preview): CSR-inhoud, controle tegen het template en het certificaat. */
function preview_box(array $p, string $mode): string
{
    ob_start();
    if ($p['state'] === 'invalid') {
        echo '<div class="pv-head pv-err"><b>Niet leesbaar</b><span>' . e($p['errors'][0] ?? '') . '</span></div>';
        return (string)ob_get_clean();
    }
    $c = $p['cert'];
    $sanList = function (array $s): string {
        $o = '';
        foreach (['dns' => 'DNS', 'ip' => 'IP', 'email' => 'e-mail'] as $k => $l) {
            foreach ($s[$k] as $v) {
                $o .= '<li><span class="pill p-mute">' . $l . '</span> <span class="mono">' . e($v) . '</span></li>';
            }
        }
        return $o !== '' ? '<ul class="pv-sans">' . $o . '</ul>' : '<span class="mute">geen</span>';
    };
    $n = count($p['errors']);
    if ($n) {
        echo '<div class="pv-head pv-err"><b>' . ($n === 1 ? 'Dit gaat niet lukken' : "$n problemen") . '</b><span>Pas de '
            . ($mode === 'csr' ? 'CSR' : 'gegevens') . ' aan; zo wordt de aanvraag geweigerd.</span></div>';
    } else {
        echo '<div class="pv-head pv-ok"><b>Voldoet aan het template</b><span>'
            . ($c['approval'] === 'auto' ? 'Het certificaat wordt na indienen direct uitgegeven.' : 'Na indienen moet een goedkeurder de aanvraag nog goedkeuren.')
            . '</span></div>';
    }
    if ($n || $p['warnings']) {
        echo '<ul class="pv-checks">';
        foreach ($p['errors'] as $m) {
            echo '<li class="bad">' . e($m) . '</li>';
        }
        foreach ($p['warnings'] as $w) {
            $w = is_array($w) ? $w : ['text' => $w, 'href' => '', 'action' => ''];
            echo '<li class="warn">' . e($w['text']) . ($w['href'] !== '' ? ' <a href="' . e($w['href']) . '">' . e($w['action']) . '</a>' : '') . '</li>';
        }
        echo '</ul>';
    }
    echo '<div class="pv-cols">';
    echo '<div><h3>Wat er in het certificaat komt</h3><dl>';
    foreach ($c['subject'] as [$l, $v]) {
        echo '<dt>' . e($l) . '</dt><dd>' . e($v) . '</dd>';
    }
    echo '<dt>SAN\'s</dt><dd>' . $sanList($c['sans']) . '</dd>';
    echo '<dt>Geldig</dt><dd>' . date('d-m-Y', $c['from']) . ' t/m ' . date('d-m-Y', $c['to']) . ' <span class="small mute">(' . (int)$c['days'] . ' dagen'
        . ($c['cut'] ? ', ingekort' : '') . ')</span></dd>';
    echo '<dt>Doel</dt><dd>' . e(implode(', ', $c['eku'])) . '</dd>';
    echo '<dt>Sleutel</dt><dd>' . e($c['key']) . ' <span class="small mute">· ' . e(implode(', ', $c['ku'])) . '</span></dd>';
    if ($c['issuer'] !== '') {
        echo '<dt>Uitgegeven door</dt><dd>' . e($c['issuer']) . '</dd>';
    }
    echo '</dl>';
    if ($c['dropped']) {
        echo '<p class="small mute">' . implode('<br>', array_map('RzPKI\e', $c['dropped'])) . '</p>';
    }
    echo '</div>';
    if ($p['csr']) {
        $r = $p['csr'];
        echo '<div><h3>Wat er in de CSR staat</h3><dl>';
        foreach ($r['subject'] as [$l, $v]) {
            echo '<dt>' . e($l) . '</dt><dd>' . e($v) . '</dd>';
        }
        echo '<dt>SAN\'s</dt><dd>' . $sanList($r['sans']) . '</dd>';
        echo '<dt>Sleutel</dt><dd>' . e($r['key']) . '</dd>';
        echo '<dt>Handtekening</dt><dd>' . e($r['sigalg']) . ' ' . ($r['sig_ok'] ? '<span class="pill p-ok">klopt</span>' : '<span class="pill p-err">klopt niet</span>') . '</dd>';
        echo '<dt>Publieke sleutel</dt><dd><span class="mono small pv-fp">SHA-256 ' . e($r['pub_sha256']) . '</span>'
            . '<div class="hint">Zelfde waarde op je apparaat? <span class="mono">openssl pkey -in sleutel.key -pubout -outform der | sha256sum</span></div></dd>';
        echo '</dl></div>';
    }
    echo '</div>';
    if ($p['csr']) {
        echo '<details class="pv-raw"><summary class="small">Alles tonen (zoals <span class="mono">openssl req -text</span>)</summary><pre>' . e($p['csr']['text']) . '</pre></details>';
    }
    return (string)ob_get_clean();
}
