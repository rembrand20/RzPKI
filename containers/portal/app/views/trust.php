<?php namespace RzPKI; $title = 'Root installeren'; $wide = true;
$base = 'http://' . $s['fqdn'];
?>
<div class="card">
<h1>Vertrouw <?= e($s['org'] ?: Brand::NAME) ?> op je apparaat</h1>
<?php if (!$root): ?>
  <p class="mute">De root CA is nog niet geïnstalleerd.</p>
<?php else: ?>
  <p>Installeer de root CA één keer op elk apparaat. Daarna vertrouwt het alle certificaten van <?= e(Brand::NAME) ?>: geen waarschuwingen meer bij je NAS, Proxmox, Home Assistant en de rest.</p>
  <div class="trust-top">
    <div class="trust-qr"><?= Qr::svg($base . '/ca', 4) ?><div class="small mute">Scan met je telefoon</div></div>
    <dl class="small">
      <dt>Naam</dt><dd><?= e($root['cn']) ?></dd>
      <dt>Geldig tot</dt><dd><?= fmt_ts($root['not_after'], false) ?></dd>
      <dt>SHA-256</dt><dd class="mono"><?= e($root['sha256']) ?></dd>
    </dl>
  </div>
  <p class="small mute">Controleer na het downloaden of de SHA-256-vingerafdruk overeenkomt. Deze pagina werkt ook via gewoon http, zodat hij al opent voordat de root vertrouwd wordt.</p>
  <div class="actions">
    <a class="btn primary" href="/ca/root.mobileconfig">iPhone / iPad / Mac</a>
    <a class="btn" href="/ca/root.crt">Android / Windows (.crt)</a>
    <a class="btn" href="/ca/root.pem">PEM (Linux, apps)</a>
  </div>
<?php endif; ?>
</div>
<?php if ($root): ?>
<details class="card"><summary>iPhone en iPad</summary><ol>
  <li>Tik op <em>iPhone / iPad / Mac</em> hierboven (in Safari) en kies <em>Sta toe</em>.</li>
  <li><em>Instellingen → Profiel gedownload → Installeer</em>.</li>
  <li>Belangrijk: <em>Instellingen → Algemeen → Info → Certificaatvertrouwen</em> en zet <strong><?= e($root['cn']) ?></strong> aan.</li></ol></details>
<details class="card"><summary>Mac</summary><ol>
  <li>Download het profiel en open <em>Systeeminstellingen → Privacy en beveiliging → Profielen</em> → installeer.</li>
  <li>Of: open <code>root.crt</code> in Sleutelhangertoegang, kies sleutelhanger <em>Systeem</em>, dubbelklik het certificaat → <em>Vertrouw → Altijd vertrouwen</em>.</li></ol>
  <pre>sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain root.crt</pre></details>
<details class="card"><summary>Android</summary><ol>
  <li>Download <code>root.crt</code>.</li>
  <li><em>Instellingen → Beveiliging → Meer beveiligingsinstellingen → Versleuteling en inloggegevens → Certificaat installeren → CA-certificaat</em> (de naam verschilt per merk; zoek in Instellingen op "CA-certificaat").</li>
  <li>Let op: veel apps vertrouwen alleen systeem-CA's; Chrome en de meeste browsers werken wel.</li></ol></details>
<details class="card"><summary>Windows</summary><ol>
  <li>Download <code>root.crt</code>, dubbelklik → <em>Certificaat installeren → Lokale computer → Alle certificaten in het volgende archief → Vertrouwde basiscertificeringsinstanties</em>.</li>
  <li>Of in een PowerShell als administrator:</li></ol>
  <pre>Invoke-WebRequest <?= e($base) ?>/ca/root.crt -OutFile root.crt
Import-Certificate -FilePath .\root.crt -CertStoreLocation Cert:\LocalMachine\Root</pre>
  <p class="small mute">Firefox gebruikt zijn eigen lijst: zet <code>security.enterprise_roots.enabled</code> op true in about:config, of importeer de root in Firefox zelf.</p></details>
<details class="card"><summary>Linux</summary>
  <pre># Rocky, Alma, RHEL, Fedora
sudo curl -fsSL <?= e($base) ?>/ca/root.pem -o /etc/pki/ca-trust/source/anchors/rzpki-root.pem
sudo update-ca-trust
# Debian, Ubuntu, Raspberry Pi OS, Proxmox
sudo curl -fsSL <?= e($base) ?>/ca/root.pem -o /usr/local/share/ca-certificates/rzpki-root.crt
sudo update-ca-certificates</pre></details>
<details class="card"><summary>Containers (Docker, Podman)</summary>
  <p>Een container heeft zijn eigen CA-lijst. Koppel de root erin, of bouw hem in het image:</p>
  <pre># bij het starten (alleen-lezen; :Z bij SELinux)
-v /etc/pki/ca-trust/source/anchors/rzpki-root.pem:/etc/ssl/certs/rzpki-root.pem:ro,Z

# of in een Containerfile/Dockerfile (Debian/Alpine-basis)
ADD <?= e($base) ?>/ca/root.pem /usr/local/share/ca-certificates/rzpki-root.crt
RUN update-ca-certificates</pre></details>
<?php endif; ?>
