<?php namespace RzPKI; $title = $c['cn']; ?>
<h1><?= e($c['cn']) ?> <?= status_pill($c['status']) ?></h1>
<div class="card"><dl>
  <dt>Subject</dt><dd><?= e($info['subject']) ?></dd>
  <dt>Uitgever</dt><dd><?= e($info['issuer']) ?></dd>
  <dt>Serial</dt><dd class="mono"><?= e($c['serial_hex']) ?></dd>
  <dt>Geldig</dt><dd><?= fmt_ts($info['not_before']) ?> → <?= fmt_ts($info['not_after']) ?></dd>
  <?php if ($info['san']): ?><dt>SAN</dt><dd><?= e($info['san']) ?></dd><?php endif; ?>
  <?php if ($info['eku']): ?><dt>Gebruik</dt><dd><?= e($info['eku']) ?></dd><?php endif; ?>
  <dt>Uitgegeven via</dt><dd><?= $tpl ? 'template ' . e($tpl['name']) : e($c['provisioner']) ?><?php if ($req): ?> · <a href="/requests/<?= (int)$req['id'] ?>">aanvraag #<?= (int)$req['id'] ?></a> door <?= e($req['requester']) ?><?php endif; ?></dd>
  <?php if ($c['status'] === 'revoked'): ?><dt>Ingetrokken</dt><dd><?= fmt_ts($c['revoked_at']) ?> · <?= e($c['revoke_reason']) ?></dd><?php endif; ?>
  <?php if ($usedAt): ?><dt>In gebruik op</dt><dd><?= e(implode(', ', $usedAt)) ?> <span class="small mute">(netwerkscan)</span></dd><?php endif; ?>
  <dt>SHA-256</dt><dd class="mono small"><?= e($info['sha256']) ?></dd>
</dl>
<h3>Downloaden</h3>
<?php if ($keyMode !== ''): // met sleutel: via de aanvraag ?>
<form method="post" action="/requests/<?= (int)$req['id'] ?>/download" enctype="multipart/form-data"><?= csrf_field() ?>
  <input type="hidden" name="back" value="/certs/<?= e($c['serial_hex']) ?>">
<?php else: ?>
<form method="post" action="/certs/<?= e($c['serial_hex']) ?>/download"><?= csrf_field() ?>
<?php endif; ?>
  <?php download_panel('cert', Bundle::safeName($c['cn']), $keyMode, $c['cn'] . ' · geldig tot ' . fmt_ts($info['not_after'], false), $tpl); ?>
  <div class="actions"><button class="primary" data-dl-go>Downloaden</button>
  <?php if ($req): ?><a class="btn" href="/requests/<?= (int)$req['id'] ?>">Aanvraag →</a>
  <?php if ($req['status'] === 'issued' && ($req['requester'] === $user['username'] || $user['role'] === 'admin')): ?><a class="btn" href="/requests/<?= (int)$req['id'] ?>#vernieuwen">Vernieuwen…</a><?php endif; ?><?php endif; ?></div>
</form></div>
<?php if ($c['status'] === 'valid' && App::can('approver')): ?>
<div class="card"><h2>Intrekken</h2>
<form method="post" action="/certs/<?= e($c['serial_hex']) ?>/revoke" class="row end"><?= csrf_field() ?>
  <div><label>Reden</label><select name="reason"><?php foreach (REVOKE_REASONS as $k => $v): ?><option value="<?= $k ?>"><?= e($v) ?></option><?php endforeach; ?></select></div>
  <div><label class="check"><input type="checkbox" required> Ik weet het zeker</label></div>
  <div><button class="danger">Intrekken</button></div>
</form></div><?php endif; ?>
<?php if ($c['status'] === 'valid' || $deploys) deploys_box($deploys, $c['cn']); ?>
<?php if ($c['status'] === 'valid') deploy_help(Bundle::safeName($c['cn']), $s['fqdn']); ?>
<?php timeline_box($timeline); ?>
<details class="card"><summary>PEM</summary><pre><?= e($c['pem']) ?></pre></details>
