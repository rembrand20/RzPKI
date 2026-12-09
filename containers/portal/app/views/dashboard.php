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
<div class="card"><h2>Verloopt binnenkort</h2>
<?php if ($expiring): ?><div class="tbl"><table><tr><th>Naam</th><th>Bron</th><th>Verloopt</th></tr>
<?php foreach ($expiring as $c): $d = days_left($c['not_after']); ?>
<tr><td><a href="/certs/<?= e($c['serial_hex']) ?>"><?= e($c['cn']) ?></a></td><td class="small mute"><?= e($c['provisioner']) ?></td>
<td><span class="pill <?= $d < 7 ? 'p-err' : 'p-warn' ?>"><?= $d ?> d</span> <?= fmt_ts($c['not_after'], false) ?></td></tr>
<?php endforeach; ?></table></div><?php else: ?><p class="mute">Niets verloopt binnen 30 dagen.</p><?php endif; ?>
</div>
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
