<?php namespace RzPKI; $title = 'Certificaten'; ?>
<h1>Uitgegeven certificaten</h1>
<form class="card row end" method="get">
  <div><label>Zoeken</label><input type="text" name="q" value="<?= e($q) ?>" placeholder="naam, SAN of serial"></div>
  <div><label>Status</label><select name="status">
  <?php foreach (['valid' => 'Geldig', 'revoked' => 'Ingetrokken', 'expired' => 'Verlopen', '' => 'Alle'] as $v => $l): ?>
    <option value="<?= $v ?>" <?= $status === $v ? 'selected' : '' ?>><?= $l ?></option><?php endforeach; ?></select></div>
  <div><button>Filter</button></div>
</form>
<form method="post" action="/certs/download" data-bulk enctype="multipart/form-data"><?= csrf_field() ?>
<div class="card tbl"><table>
<tr><th class="ck"><input type="checkbox" data-check-all title="Alles selecteren"></th><th>Naam</th><th>SAN</th><th>Bron</th><th>Status</th><th>Verloopt</th></tr>
<?php foreach ($certs as $c): $d = days_left($c['not_after']); ?>
<tr><td class="ck"><input type="checkbox" name="serials[]" value="<?= e($c['serial_hex']) ?>" data-pick></td><td><a href="/certs/<?= e($c['serial_hex']) ?>"><?= e($c['cn']) ?></a><div class="small mono mute"><?= e($c['serial_hex']) ?></div></td>
<td class="small"><?= e($c['san']) ?></td><td class="small"><?= e($c['provisioner']) ?></td>
<td><?= status_pill($c['status']) ?></td>
<td class="small"><?= fmt_ts($c['not_after'], false) ?><?php if ($c['status'] === 'valid' && $d <= ($warn[$c['serial_hex']] ?? 30)): ?> <span class="pill p-warn"><?= $d ?> d</span><?php endif; ?></td></tr>
<?php endforeach; if (!$certs): ?><tr><td colspan="6" class="mute">Geen certificaten gevonden</td></tr><?php endif; ?>
</table></div>
<div class="card bulk" data-bulkbar hidden>
  <h2><span data-count>0</span> geselecteerd · downloaden als ZIP</h2>
  <?php download_panel('bulk', 'certificaat', empty($user['uk_pub']) ? '' : 'owner'); ?>
  <p class="small mute">Eén map per certificaat. Privésleutels gaan alleen mee van je eigen certificaten die in de sleutelkluis staan.</p>
  <div class="actions"><button class="primary" data-dl-go>Downloaden als ZIP</button></div>
</div>
</form>
