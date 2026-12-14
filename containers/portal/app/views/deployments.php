<?php namespace RzPKI; $title = 'Installaties';
$fqdn = App::setting('fqdn');
?>
<h1>Installaties</h1>
<p class="mute">Apps waarop <code>rzpki deploy</code> het certificaat automatisch installeert, vernieuwt en controleert:
SABnzbd, Sonarr, Radarr, Lidarr, Readarr, Prowlarr, qBittorrent, NZBGet, Jellyfin, Tautulli, of losse PEM/PFX-bestanden.
Werkt met containers in Podman en Docker. De CLI meldt zich hier na elke run.</p>

<div class="card tbl">
<table>
<tr><th>App</th><th>Op</th><th>Certificaat</th><th>Status</th><th>Laatste melding</th><th></th></tr>
<?php foreach ($list as $d): [$sl, $sc] = Deployments::STATUS[$d['state']] ?? [$d['state'], 'p-mute']; ?>
<tr>
  <td><strong><?= e($d['name']) ?></strong><div class="small mute"><?= e($d['title']) ?><?= $d['container'] !== '' ? ' · container ' . e($d['container']) : '' ?></div></td>
  <td><?= e($d['host']) ?><?php if ($admin): ?><div class="small mute">door <?= e($d['username']) ?></div><?php endif; ?></td>
  <td><?= $d['serial_hex'] !== '' ? '<a href="/certs/' . e($d['serial_hex']) . '">' . e($d['cn']) . '</a>' : e($d['cn']) ?>
    <?php if ($d['days'] !== null): ?><div class="small mute">tot <?= fmt_ts((int)$d['not_after'], false) ?> <span class="pill <?= $d['days'] < 7 ? 'p-err' : ($d['days'] < 14 ? 'p-warn' : 'p-mute') ?>"><?= $d['days'] ?> d</span></div><?php endif; ?>
    <?php if ($d['pending']): ?><div class="small"><a href="/requests/<?= (int)$d['pending'] ?>">aanvraag #<?= (int)$d['pending'] ?></a> wacht op goedkeuring</div><?php endif; ?></td>
  <td><span class="pill <?= $sc ?>"><?= e($sl) ?></span><?php if ($d['verify'] !== ''): ?><div class="small mute">gecontroleerd op <?= e($d['verify']) ?></div><?php endif; ?></td>
  <td class="small"><?= fmt_ts((int)$d['last_seen']) ?><?php if ($d['message'] !== ''): ?><div class="<?= $d['state'] === 'error' ? 'err-c' : 'mute' ?>"><?= e($d['message']) ?></div><?php endif; ?></td>
  <td><form method="post" action="/deployments/<?= (int)$d['id'] ?>/delete" data-confirm="<?= e($d['name'] . ' op ' . $d['host']) ?> uit de lijst halen? Op de server zelf verandert er niets."><?= csrf_field() ?>
    <button class="sm" title="Uit de lijst halen">✕</button></form></td>
</tr>
<?php endforeach; if (!$list): ?><tr><td colspan="6" class="mute">Nog geen installaties. Maak hieronder het commando en draai het op de server waar de app draait.</td></tr><?php endif; ?>
</table></div>

<form class="card" method="get" action="/deployments#commando" id="commando">
  <h2>Nieuwe installatie</h2>
  <?php if ($from) flash_box('info', 'Gevonden op ' . $from['host'] . ':' . $from['port'] . ($from['issuer_cn'] ? ' met een certificaat van ' . $from['issuer_cn'] : '')
      . '. Vul aan welke app het is en hoe de container heet; na de installatie ziet de volgende netwerkscan het RzPKI-certificaat.'); ?>
  <?php if ($from): ?><input type="hidden" name="from" value="<?= (int)$from['id'] ?>"><?php endif; ?>
  <div class="row">
    <div><label>App</label><select name="profile" required><option value="">Kies…</option>
      <?php foreach (Deployments::PROFILES as $k => [$l]): ?><option value="<?= $k ?>" <?= $f['profile'] === $k ? 'selected' : '' ?>><?= e($l) ?></option><?php endforeach; ?></select></div>
    <div><label>Container <span class="hint">naam in podman/docker ps</span></label><input type="text" name="container" value="<?= e($f['container']) ?>" placeholder="sonarr"></div>
    <div><label>Naam op het certificaat</label><input type="text" name="cn" value="<?= e($f['cn']) ?>" placeholder="sonarr.thuis.lan" required></div>
  </div>
  <details <?= $f['sans'] . $f['dir'] . $f['port'] . $f['verify'] . $f['name'] !== '' || $f['template'] !== 'web' ? 'open' : '' ?>><summary class="small">Meer opties</summary>
  <div class="row">
    <div><label>Extra namen/IP's <span class="hint">komma-gescheiden</span></label><input type="text" name="sans" value="<?= e($f['sans']) ?>" placeholder="192.168.2.203"></div>
    <div><label>Template</label><select name="template"><?php foreach ($tpls as $t): ?><option value="<?= e($t['slug']) ?>" <?= $f['template'] === $t['slug'] ? 'selected' : '' ?>><?= e($t['name']) ?></option><?php endforeach; ?></select></div>
    <div><label>Naam van de installatie <span class="hint">standaard de container</span></label><input type="text" name="name" value="<?= e($f['name']) ?>"></div>
  </div>
  <div class="row">
    <div><label>Map <span class="hint">zonder container, of als de config niet op /config zit</span></label><input type="text" name="dir" value="<?= e($f['dir']) ?>" placeholder="/home/rehman/sonarr/config"></div>
    <div><label>HTTPS-poort in de container</label><input type="text" name="port" value="<?= e($f['port']) ?>" inputmode="numeric" placeholder="standaard"></div>
    <div><label>Controleren op <span class="hint">host:poort</span></label><input type="text" name="verify" value="<?= e($f['verify']) ?>" placeholder="automatisch"></div>
  </div></details>
  <div class="actions"><button class="primary">Commando maken</button></div>

  <?php if ($cmd !== ''): [$pt, $pport, $pfmt, $pnote] = Deployments::PROFILES[$f['profile']]; ?>
  <h3><?= e($pt) ?></h3>
  <p class="small"><?= e($pnote) ?><?= $pport ? " Publiceer poort $pport van de container (bijv. <code>-p $pport:$pport</code>), anders kan rzpki het resultaat niet controleren." : '' ?></p>
  <ol class="small">
    <li>Eenmalig op die server: installeer de CLI (<a href="/downloads">Downloads</a>), maak een <a href="/tokens">API-token</a> en koppel:
      <pre>rzpki config --server https://<?= e($fqdn) ?> --token rzp_...</pre></li>
    <li>Installeren (als root, of als de gebruiker van de rootless containers):
      <textarea id="deploy-cmd" class="mono" rows="2" readonly><?= e($cmd) ?></textarea>
      <button type="button" class="sm" data-copy="deploy-cmd">Kopiëren</button></li>
    <li>Automatisch vernieuwen (dagelijkse controle, vernieuwt na 2/3 van de looptijd):<pre>rzpki deploy timer</pre></li>
  </ol>
  <p class="small mute">Wat het doet: zoekt de container en zijn configmap, maakt een nieuwe sleutel en vraagt het certificaat aan
  (wacht het op goedkeuring, dan installeert de volgende run het), zet de bestanden in <code>/config/rzpki/</code> met de eigenaar van de configmap,
  past de HTTPS-instellingen van de app aan (met een kopie <code>.rzpki-backup</code> van het origineel), herstart de container en controleert
  of de app het nieuwe certificaat met de keten serveert.<?= $pfmt === 'PFX' ? ' Voor deze app maakt het een PFX met een eigen wachtwoord (nodig: openssl op de host).' : '' ?></p>
  <?php endif; ?>
  <p class="small mute">Geen eigen HTTPS: <?= e(implode(', ', Deployments::NO_TLS)) ?>. Zet daar een reverse proxy voor (Caddy, Nginx Proxy Manager, Traefik) en installeer het certificaat op de proxy.</p>
</form>
