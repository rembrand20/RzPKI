<?php namespace RzPKI; $title = 'Netwerk';
$running = !empty($st['running']);
$tf = fn($e) => Network::TRUST[$e['error'] !== '' && !$e['tls'] ? 'error' : ($e['trust'] ?: 'error')] ?? ['?', 'p-mute'];
?>
<h1>Netwerk</h1>
<p class="mute">Zoekt op je netwerk naar diensten met TLS (HTTPS en dergelijke) en controleert welk certificaat erop staat:
wanneer het verloopt, of het vertrouwd wordt, of de keten compleet is en of de naam klopt. Ook certificaten van buiten deze PKI worden getoond.</p>
<?php if ($agentErr): ?><div class="flash err">De agent is niet bereikbaar: <?= e($agentErr) ?></div><?php endif; ?>

<div class="grid">
  <a class="card" href="/network"><div class="stat"><?= $sum['total'] ?><small>Diensten gevonden</small></div></a>
  <a class="card" href="/network?f=problems"><div class="stat <?= $sum['errors'] ? 'err-c' : ($sum['problems'] ? 'warn-c' : '') ?>"><?= $sum['problems'] ?><small>Met een probleem</small></div></a>
  <a class="card" href="/network?f=expiring"><div class="stat warn-c"><?= $sum['expiring'] + $sum['expired'] ?><small>Verlopen of binnen 30 dagen</small></div></a>
  <div class="card"><div class="stat"><?= $sum['untrusted'] ?><small>Niet vertrouwd of zelfondertekend</small></div></div>
</div>

<div class="card" id="scan" data-scan-running="<?= $running ? '1' : '0' ?>">
  <h2>Scan</h2>
  <div data-scan-progress <?= $running ? '' : 'hidden' ?>>
    <p><strong>Bezig met scannen…</strong> <span data-scan-text><?= (int)($st['done'] ?? 0) ?> van <?= (int)($st['total'] ?? 0) ?></span></p>
    <div class="progress"><div class="bar" data-scan-bar style="width:<?= !empty($st['total']) ? round(100 * $st['done'] / $st['total']) : 0 ?>%"></div></div>
    <p class="hint">Je kunt deze pagina gewoon verlaten; de scan loopt door en de uitslag wordt bewaard.</p>
  </div>
  <div data-scan-idle <?= $running ? 'hidden' : '' ?>>
    <p><?= $sum['last'] ? 'Laatste scan: ' . fmt_ts($sum['last']) . '.' : 'Er is nog niet gescand.' ?>
    <?= $s['scan_auto'] !== '' ? ' Automatisch: ' . e(strtolower(Network::AUTO[$s['scan_auto']])) . ' om ' . e($s['scan_time']) . '.' : '' ?></p>
    <form method="post" action="/network/scan" class="actions"><?= csrf_field() ?><button class="primary" <?= Network::targets() ? '' : 'disabled' ?>>Nu scannen</button>
    <?php if (!Network::targets()): ?><span class="hint">Vul eerst hieronder in wat er gescand moet worden.</span><?php endif; ?></form>
  </div>
</div>

<div class="card tbl">
  <div style="display:flex;flex-wrap:wrap;gap:8px;justify-content:space-between;align-items:center">
    <h2>Gevonden diensten</h2>
    <div class="actions" style="margin:0"><?php foreach (['' => 'Alles', 'problems' => 'Problemen', 'expiring' => 'Verloopt', 'ignored' => 'Genegeerd'] as $k => $l): ?>
      <a class="btn sm<?= $f === $k ? ' primary' : '' ?>" href="/network<?= $k !== '' ? '?f=' . $k : '' ?>"><?= $l ?></a><?php endforeach; ?></div>
  </div>
<table class="net">
<tr><th>Adres</th><th>Certificaat</th><th>Status</th><th>Verloopt</th><th>Opmerkingen</th><th></th></tr>
<?php foreach ($list as $e): [$tl, $tc] = $tf($e); $dep = Deployments::forEndpoint($e, $deps); ?>
<tr class="<?= $e['ignored'] ? 'mute' : '' ?>">
  <td><strong><?= e($e['host']) ?>:<?= (int)$e['port'] ?></strong>
    <div class="small mute"><?= e(implode(' · ', array_filter([$e['name'] !== $e['host'] ? $e['name'] : '', $e['ip'] !== $e['host'] ? $e['ip'] : '', $e['version']]))) ?></div>
    <?php if ($e['stale']): ?><div class="small warn-c">Niet gezien bij de laatste scan (<?= fmt_ts((int)$e['last_seen'], false) ?>)</div><?php endif; ?></td>
  <td><?php if ($e['cn'] !== '' || $e['chain']): ?>
    <?= $e['cert'] ? '<a href="/certs/' . e($e['serial_hex']) . '">' . e($e['cn'] ?: '(geen CN)') . '</a>' : e($e['cn'] ?: '(geen CN)') ?>
    <div class="small mute">door <?= e($e['issuer_cn']) ?></div><?php else: ?><span class="mute">–</span><?php endif; ?></td>
  <td><span class="pill <?= $tc ?>"><?= e($tl) ?></span><?php if ($e['trusted_by'] === 'vorige root'): ?> <span class="pill p-warn">vorige root</span><?php endif; ?>
    <?php if ($e['tls'] && !$e['name_ok'] && $e['trust'] !== 'selfsigned'): ?><div><span class="pill p-err">naam klopt niet</span></div><?php endif; ?></td>
  <td class="small"><?php if ($e['days'] !== null): ?><?= fmt_ts((int)$e['not_after'], false) ?>
    <span class="pill <?= $e['days'] < 0 ? 'p-err' : ($e['days'] < 14 ? 'p-err' : ($e['days'] < 30 ? 'p-warn' : 'p-mute')) ?>"><?= $e['days'] < 0 ? 'verlopen' : $e['days'] . ' d' ?></span><?php endif; ?></td>
  <td class="small"><?php if ($e['error'] !== ''): ?><div class="err-c"><?= e($e['error']) ?></div><?php endif; ?>
    <?php foreach ($e['problems'] as $pr): ?><div><?= e($pr) ?></div><?php endforeach; ?>
    <?php if ($e['sev'] === 'ok' && $e['error'] === ''): ?><span class="ok-c">In orde</span><?php endif; ?>
    <?php if ($dep): ?><div><a class="pill <?= (Deployments::STATUS[$dep['state']] ?? ['', 'p-mute'])[1] ?>" href="/deployments" title="<?= e($dep['message']) ?>">rzpki deploy: <?= e($dep['name'] . ' op ' . $dep['host']) ?></a></div>
    <?php elseif ($e['tls'] && $e['trust'] !== 'rzpki' && $e['trust'] !== 'public' && !$e['ignored']): ?><div class="actions" style="margin:4px 0 0">
      <a class="btn sm primary" href="/deployments?from=<?= (int)$e['id'] ?>#commando" title="Automatisch een RzPKI-certificaat installeren en vernieuwen met rzpki deploy">Vervangen door RzPKI-certificaat</a>
      <a class="btn sm" href="/request?cn=<?= urlencode(strtolower($e['name'] && filter_var($e['host'], FILTER_VALIDATE_IP) ? $e['name'] : $e['host'])) ?>&amp;sans=<?= urlencode(filter_var($e['ip'], FILTER_VALIDATE_IP) ? $e['ip'] : '') ?>" title="Zelf aanvragen en installeren">Handmatig</a></div><?php endif; ?>
    <?php if ($e['chain']): ?><details><summary class="small">Keten (<?= count($e['chain']) ?>)</summary>
      <ol class="chain"><?php foreach ($e['chain'] as $c): ?><li><strong><?= e($c['cn'] ?: $c['subject']) ?></strong>
        <div class="mute">uitgegeven door <?= e($c['issuer_cn']) ?> · <?= e($c['key']) ?> · geldig tot <?= date('d-m-Y', (int)$c['not_after']) ?><?= $c['self_signed'] ? ' · zelfondertekend' : '' ?></div>
        <?php if ($c['names']): ?><div class="mono"><?= e(implode(', ', array_slice($c['names'], 0, 12))) ?></div><?php endif; ?>
        <div class="mono mute">SHA-256 <?= e(substr($c['sha256'], 0, 32)) ?>…</div></li><?php endforeach; ?></ol></details><?php endif; ?></td>
  <td class="nowrap"><form method="post" action="/network/<?= (int)$e['id'] ?>/<?= $e['ignored'] ? 'unignore' : 'ignore' ?>" class="inl"><?= csrf_field() ?><input type="hidden" name="f" value="<?= e($f) ?>">
      <button class="sm" title="<?= $e['ignored'] ? 'Weer volgen' : 'Geen meldingen voor deze dienst' ?>"><?= $e['ignored'] ? 'Volgen' : 'Negeren' ?></button></form>
    <form method="post" action="/network/<?= (int)$e['id'] ?>/delete" class="inl" data-confirm="<?= e($e['host'] . ':' . $e['port']) ?> uit de lijst verwijderen?"><?= csrf_field() ?><input type="hidden" name="f" value="<?= e($f) ?>">
      <button class="sm" title="Uit de lijst halen">✕</button></form></td>
</tr>
<?php endforeach; if (!$list): ?><tr><td colspan="6" class="mute"><?= $f !== '' ? 'Niets in deze selectie.' : 'Nog niets gevonden. Vul hieronder in wat er gescand moet worden en start een scan.' ?></td></tr><?php endif; ?>
</table></div>

<form class="card" method="post" action="/network/settings" id="instellingen"><?= csrf_field() ?>
  <h2>Wat scannen</h2>
  <div class="row">
    <div style="flex:2 1 320px"><label>Adressen en bereiken</label>
      <textarea name="scan_targets" rows="6" class="mono" placeholder="192.168.2.0/24&#10;192.168.10.10-60&#10;pve01.thuis.lan&#10;truenas.thuis.lan:443&#10;unifi.thuis.lan:8443"><?= e($old['scan_targets'] ?? $s['scan_targets']) ?></textarea>
      <div class="hint">Eén per regel. Een bereik (<code>192.168.2.0/24</code> of <code>192.168.2.10-50</code>) wordt op alle poorten hieronder gescand. Een naam ook, en met <code>:poort</code> alleen die poort.
        Een naam wordt altijd getoond, ook als hij niet bereikbaar is; zo zie je meteen als een apparaat wegvalt. <code>#</code> = commentaar.</div></div>
    <div style="flex:1 1 220px"><label>Poorten</label>
      <textarea name="scan_ports" rows="3" class="mono"><?= e($old['scan_ports'] ?? $s['scan_ports']) ?></textarea>
      <div class="hint">Standaard: <?= e(Network::DEFAULT_PORTS) ?>. 8006 = Proxmox, 8007 = Proxmox Backup, 5001 = Synology, 8443 = UniFi, 9090 = SABnzbd/Cockpit, 9898/6868/6969 = Sonarr/Radarr, Lidarr/Readarr, Prowlarr (HTTPS), 6791 = NZBGet, 8920 = Jellyfin, 853 = DNS-over-TLS (AdGuard), 636 = LDAPS.</div>
      <label>Automatisch scannen</label>
      <div class="row"><div><select name="scan_auto"><?php foreach (Network::AUTO as $k => $l): ?><option value="<?= $k ?>" <?= $s['scan_auto'] === $k ? 'selected' : '' ?>><?= e($l) ?></option><?php endforeach; ?></select></div>
        <div><input type="time" name="scan_time" value="<?= e($s['scan_time']) ?>"></div></div>
      <div class="hint">Problemen en certificaten die bijna verlopen komen in de meldingen (Instellingen → Meldingen) en in Home Assistant.</div></div>
  </div>
  <div class="actions"><button class="primary">Opslaan</button> <button name="go" value="scan">Opslaan en nu scannen</button></div>
</form>
