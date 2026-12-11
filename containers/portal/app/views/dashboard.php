<?php namespace RzPKI; $title = 'Dashboard'; ?>
<h1>Dashboard</h1>
<?php if ($s['root_installed'] !== '1' || $s['ica_installed'] !== '1'): ?>
  <div class="flash warn">De PKI is nog niet volledig geïnstalleerd.
  <?php if ($user['role'] === 'admin'): ?><a href="/pki">Ga naar PKI-installatie →</a><?php endif; ?></div>
<?php endif; ?>
<?php if ($crl && $crl['days'] !== null && $crl['days'] < 30): ?>
  <div class="flash <?= $crl['days'] < 7 ? 'err' : 'warn' ?>">De root-CRL verloopt over <?= (int)$crl['days'] ?> dagen (<?= fmt_ts($crl['next']) ?>). Vernieuw hem via PKI → Root-CRL vernieuwen.</div>
<?php endif; ?>
<div class="grid">
  <div class="card"><div class="stat"><?= $stats['valid'] ?><small>Geldige certificaten</small></div></div>
  <div class="card"><div class="stat warn-c"><?= $stats['expiring'] ?><small>Verlopen binnen 30 dagen</small></div></div>
  <?php if (App::can('approver')): ?><a class="card" href="/pending"><div class="stat err-c"><?= $stats['pending'] ?><small>Wachten op goedkeuring</small></div></a><?php endif; ?>
  <div class="card"><div class="stat"><?= $stats['revoked'] ?><small>Ingetrokken</small></div></div>
</div>
<?php if ($mon): $b = $mon['backup']; $n = $mon['network']; ?>
<?php if ($mon['problems']): ?><div class="flash warn"><strong>Let op:</strong> <?= e(implode(' ', $mon['problems'])) ?></div><?php endif; ?>
<div class="grid">
  <a class="card" href="/network"><div class="stat <?= $n['errors'] ? 'err-c' : ($n['problems'] ? 'warn-c' : 'ok-c') ?>"><?= $n['last'] ? $n['problems'] : '–' ?><small><?= $n['last'] ? 'Netwerk: diensten met een probleem (van ' . $n['total'] . ')' : 'Netwerk nog niet gescand' ?></small></div></a>
  <a class="card" href="/backup"><div class="stat <?= $b['last_state'] === 'failed' ? 'err-c' : ($b['last_ok'] === null || $b['age_days'] > 7 ? 'warn-c' : 'ok-c') ?>"><?= $b['last_ok'] === null ? '–' : ($b['age_days'] === 0 ? 'vandaag' : $b['age_days'] . ' d') ?><small><?= $b['last_state'] === 'failed' ? 'Laatste backup mislukt' : ($b['last_ok'] === null ? 'Nog geen geslaagde backup' : 'Laatste geslaagde backup') ?></small></div></a>
  <a class="card" href="/pki"><div class="stat <?= $mon['crl']['days'] !== null && $mon['crl']['days'] < 30 ? 'warn-c' : '' ?>"><?= $mon['crl']['days'] ?? '–' ?><small>Dagen tot de root-CRL verloopt</small></div></a>
  <div class="card"><div class="stat <?= $mon['ca']['online'] ? 'ok-c' : 'err-c' ?>"><?= $mon['ca']['online'] ? 'online' : 'uit' ?><small>Intermediate CA</small></div></div>
</div>
<?php endif; ?>
<div class="card"><h2>Verloopt binnenkort</h2>
<?php if ($expiring): ?><div class="tbl"><table><tr><th>Naam</th><th>Bron</th><th>Verloopt</th></tr>
<?php foreach ($expiring as $c): $d = days_left($c['not_after']); ?>
<tr><td><a href="/certs/<?= e($c['serial_hex']) ?>"><?= e($c['cn']) ?></a></td><td class="small mute"><?= e($c['provisioner']) ?></td>
<td><span class="pill <?= $d < 7 ? 'p-err' : 'p-warn' ?>"><?= $d ?> d</span> <?= fmt_ts($c['not_after'], false) ?></td></tr>
<?php endforeach; ?></table></div><?php else: ?><p class="mute">Niets verloopt binnen 30 dagen.</p><?php endif; ?>
</div>
<p class="small mute">Nieuw apparaat? <a href="/ca">Installeer de root CA</a> (ook via http en met een QR-code voor je telefoon).</p>
<div class="grid2">
<div class="card"><h2>Laatst uitgegeven</h2><div class="tbl"><table>
<?php foreach ($recent as $c): ?><tr><td><a href="/certs/<?= e($c['serial_hex']) ?>"><?= e($c['cn']) ?></a></td><td class="small mute"><?= e($c['provisioner']) ?></td><td class="small"><?= fmt_ts($c['not_before'], false) ?></td></tr>
<?php endforeach; if (!$recent): ?><tr><td class="mute">Nog geen certificaten</td></tr><?php endif; ?>
</table></div></div>
<div class="card"><h2>Mijn aanvragen</h2><div class="tbl"><table>
<?php foreach ($mine as $r): ?><tr><td><a href="/requests/<?= (int)$r['id'] ?>">#<?= (int)$r['id'] ?> <?= e($r['cn']) ?></a></td><td><?= status_pill($r['status']) ?></td></tr>
<?php endforeach; if (!$mine): ?><tr><td class="mute">Geen aanvragen — <a href="/request">certificaat aanvragen</a></td></tr><?php endif; ?>
</table></div></div>
</div>
