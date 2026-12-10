<?php namespace RzPKI; $title = 'Templates'; $caOld = $s['ica_installed'] === '1' && (int)$s['ca_config_v'] < StepCa::CONFIG_V; ?>
<h1>Certificaattemplates</h1>
<?php if ($caOld): ?>
<div class="flash warn">De CA moet eenmalig worden bijgewerkt voor templates (een extra provisioner; step-ca herstart een paar seconden).
  Dat gebeurt ook automatisch bij de eerste goedkeuring.
  <form method="post" action="/templates/ca" style="display:inline"><?= csrf_field() ?><button class="sm">Nu bijwerken</button></form></div>
<?php endif; ?>
<?php if ($pendingAccess): ?>
<div class="card" id="toegang"><h2>Toegangsverzoeken <b class="badge"><?= count($pendingAccess) ?></b></h2>
<div class="tbl"><table>
<tr><th>Gebruiker</th><th>Template</th><th>Reden</th><th>Aangevraagd</th><th>Besluit</th></tr>
<?php foreach ($pendingAccess as $a): ?>
<tr><td><b><?= e($a['username']) ?></b><div class="small mute"><?= e(trim(($a['fullname'] ?? '') . ' · ' . (App::ROLES[$a['role'] ?? ''] ?? '?'), ' ·')) ?></div></td>
  <td><a href="/templates/<?= (int)$a['template_id'] ?>"><?= e($a['tpl_name']) ?></a></td>
  <td class="small"><?= e($a['reason']) ?></td><td class="small"><?= fmt_ts((int)$a['created_at']) ?></td>
  <td><form method="post" action="/templates/access/<?= (int)$a['id'] ?>/approve" class="inline-form"><?= csrf_field() ?>
      <select name="days" aria-label="Geldigheid toegang"><option value="0">voor onbepaalde tijd</option><option value="7">7 dagen</option><option value="30">30 dagen</option><option value="90">90 dagen</option><option value="365">1 jaar</option></select>
      <input type="text" name="note" maxlength="300" placeholder="opmerking (optioneel)" aria-label="Opmerking">
      <button class="sm primary">Goedkeuren</button>
      <button class="sm" formaction="/templates/access/<?= (int)$a['id'] ?>/reject">Afwijzen</button></form></td></tr>
<?php endforeach; ?>
</table></div></div>
<?php endif; ?>
<div class="card tbl"><table>
<tr><th>Naam</th><th>Code</th><th>Doel</th><th>Geldigheid</th><th>Sleutel</th><th>Wie</th><th>Goedkeuring</th><th></th></tr>
<?php foreach ($tpls as $t): ?>
<tr<?= $t['active'] ? '' : ' class="mute"' ?>><td><a href="/templates/<?= $t['id'] ?>"><b><?= e($t['name']) ?></b></a><?= $t['active'] ? '' : ' <span class="pill p-warn">uit</span>' ?>
  <div class="small mute"><?= e($t['description']) ?></div></td>
  <td class="mono small" style="word-break:normal;white-space:nowrap"><?= e($t['slug']) ?></td>
  <td class="small"><?= e(Templates::ekuText($t)) ?></td>
  <td class="small"><?= (int)$t['days'] ?> d <span class="mute">(max <?= (int)$t['max_days'] ?>)</span></td>
  <td class="small"><?= e(['vault' => 'kluis', 'once' => 'eenmalig', 'none' => 'niet op server'][$t['export']]) ?>
    <?= $t['win_noexport'] ? '<br><span class="mute">Windows: niet-exporteerbaar</span>' : '' ?></td>
  <td class="small"><?= e(implode(', ', array_map(fn($r) => App::ROLES[$r], $t['roles'])) ?: '—') ?>
    <?php if ($t['allow_users']): ?><br><span class="ok-c">+ <?= e(implode(', ', $t['allow_users'])) ?></span><?php endif; ?>
    <?php if ($t['deny_users']): ?><br><span class="err-c">− <?= e(implode(', ', $t['deny_users'])) ?></span><?php endif; ?></td>
  <td class="small"><?= $t['approval'] === 'auto' ? 'automatisch' : 'handmatig' ?></td>
  <td class="small" style="white-space:nowrap"><a href="/templates/<?= $t['id'] ?>">bewerken</a> · <a href="/templates/new?copy=<?= $t['id'] ?>">kopiëren</a>
    <?php if (!empty($use[$t['id']])): ?><div class="mute"><?= (int)$use[$t['id']] ?>× gebruikt</div><?php endif; ?></td></tr>
<?php endforeach; ?>
</table></div>
<div class="actions"><a class="btn primary" href="/templates/new">Nieuw template</a></div>
<?php if ($grants): ?>
<div class="card"<?= $pendingAccess ? '' : ' id="toegang"' ?>><h2>Toegang op verzoek</h2>
<div class="tbl"><table><tr><th>Gebruiker</th><th>Template</th><th>Reden</th><th>Toegekend</th><th>Geldig tot</th><th></th></tr>
<?php foreach ($grants as $g): $exp = $g['expires_at'] ? (int)$g['expires_at'] : null; ?>
<tr<?= $exp && $exp < time() ? ' class="mute"' : '' ?>><td><?= e($g['username']) ?></td><td><a href="/templates/<?= (int)$g['template_id'] ?>"><?= e($g['tpl_name']) ?></a></td>
  <td class="small"><?= e($g['reason']) ?></td><td class="small"><?= fmt_ts((int)$g['decided_at'], false) ?> door <?= e($g['decided_by']) ?></td>
  <td class="small"><?= $exp ? ($exp < time() ? 'verlopen ' : '') . fmt_ts($exp, false) : 'onbepaald' ?></td>
  <td><?php if (!$exp || $exp > time()): ?><form method="post" action="/templates/access/<?= (int)$g['id'] ?>/revoke" data-confirm="Toegang van <?= e($g['username']) ?> intrekken?"><?= csrf_field() ?><button class="sm">Intrekken</button></form><?php endif; ?></td></tr>
<?php endforeach; ?>
</table></div></div>
<?php endif; ?>
<p class="small mute">Wijzigingen gelden voor nieuwe aanvragen; uitgegeven certificaten veranderen niet. ACME (Caddy, Home Assistant, Traefik) gebruikt geen template
  maar de ACME-geldigheid uit <a href="/settings">Instellingen</a>.</p>
