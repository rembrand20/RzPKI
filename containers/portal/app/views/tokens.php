<?php namespace RzPKI; $title = 'API-tokens'; ?>
<h1>API-tokens (voor de rzpki CLI)</h1>
<?php if ($new): ?><div class="flash ok">Nieuw token — kopieer het nu, het wordt niet nog eens getoond:<pre><?= e($new) ?></pre></div><?php endif; ?>
<div class="card tbl"><table><tr><th>Naam</th><th>Auto-goedkeuren</th><th>Eigen certificaten intrekken</th><th>Aangemaakt</th><th>Laatst gebruikt</th><th></th></tr>
<?php foreach ($tokens as $t): ?><tr><td><?= e($t['name']) ?></td><td><?= $t['auto_approve'] ? '<span class="pill p-warn">ja</span>' : 'nee' ?></td>
<td><form method="post" action="/tokens/<?= (int)$t['id'] ?>/revoke-right"><?= csrf_field() ?><input type="hidden" name="on" value="<?= empty($t['can_revoke']) ? '1' : '0' ?>">
  <?= empty($t['can_revoke']) ? 'nee' : '<span class="pill p-warn">ja</span>' ?> <button class="sm"><?= empty($t['can_revoke']) ? 'Aanzetten' : 'Uitzetten' ?></button></form></td>
<td class="small"><?= fmt_ts((int)$t['created_at']) ?></td><td class="small"><?= fmt_ts((int)$t['last_used']) ?></td>
<td><form method="post" action="/tokens/<?= (int)$t['id'] ?>/delete"><?= csrf_field() ?><button class="sm danger">Intrekken</button></form></td></tr>
<?php endforeach; if (!$tokens): ?><tr><td colspan="6" class="mute">Geen tokens</td></tr><?php endif; ?></table></div>
<div class="card"><h2>Nieuw token</h2>
<form method="post" action="/tokens" class="row end"><?= csrf_field() ?>
  <div><label>Naam <span class="hint">bijv. de servernaam</span></label><input type="text" name="name" required></div>
  <?php if ($user['role'] === 'admin'): ?><div><label class="check"><input type="checkbox" name="auto_approve"> Aanvragen met dit token automatisch goedkeuren</label></div><?php endif; ?>
  <div><label class="check"><input type="checkbox" name="can_revoke"> Mag eigen certificaten intrekken <span class="hint">(alleen wat met dit account is aangevraagd, reden Vervangen of Niet meer in gebruik)</span></label></div>
  <div><button class="primary">Token maken</button></div></form>
<p class="small mute">Aanvragen via een token komen op naam van <b><?= e($user['username']) ?></b>. Zonder auto-goedkeuren landen ze in Pending.</p></div>
