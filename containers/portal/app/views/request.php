<?php namespace RzPKI; $title = 'Certificaat aanvragen'; ?>
<h1>Certificaat aanvragen</h1>
<?php if (!$tpls): ?>
  <div class="card"><p>Er zijn nog geen templates die jij mag gebruiken.<?= $others ? ' Vraag hieronder toegang aan tot het template dat je nodig hebt.' : ' Vraag een beheerder om toegang.' ?></p></div>
<?php else: $t = $sel; $gen = $t['key_source'] !== 'csr'; $csrOk = $t['key_source'] !== 'portal';
  $sanTypes = array_keys(array_filter(['DNS-namen' => $t['san']['dns'], 'IP-adressen' => $t['san']['ip'], 'e-mailadressen' => $t['san']['email']])); ?>
<form method="get" action="/request" class="card"><h2>1. Template</h2>
  <div class="tplpick">
  <?php foreach ($tpls as $x): ?>
    <label class="tplc<?= $x['id'] === $t['id'] ? ' on' : '' ?>"><input type="radio" name="template" value="<?= $x['id'] ?>" data-autosubmit <?= $x['id'] === $t['id'] ? 'checked' : '' ?>>
      <b><?= e($x['name']) ?></b><span class="small mute"><?= e($x['description']) ?></span>
      <span class="small"><?= e(Templates::ekuText($x)) ?> · <?= (int)$x['days'] ?> dagen<?= $x['approval'] === 'auto' ? ' · <span class="pill p-ok">direct</span>' : '' ?></span></label>
  <?php endforeach; ?>
  </div>
  <noscript><div class="actions"><button>Template kiezen</button></div></noscript>
</form>

<form method="post" action="/request" enctype="multipart/form-data" class="card" data-preview="/request/preview"><?= csrf_field() ?>
  <input type="hidden" name="template" value="<?= (int)$t['id'] ?>">
  <h2>2. Gegevens <span class="small mute">— <?= e($t['name']) ?></span></h2>
  <dl class="small">
    <dt>Doel</dt><dd><?= e(implode(', ', array_map(fn($k) => Templates::EKU[$k], $t['eku']))) ?></dd>
    <dt>SAN's</dt><dd><?= $sanTypes ? e(implode(', ', $sanTypes)) . ($t['san']['required'] ? ' · minimaal één verplicht' : ' · optioneel') : 'geen' ?>
      <?php if ($t['restrict_domains']): ?> · alleen <span class="mono"><?= e(implode(', ', $t['domains'])) ?></span><?php endif; ?>
      <?php if ($t['san']['dns']): ?> · wildcards <?= $t['san']['wildcard'] ? 'toegestaan' : 'niet toegestaan' ?><?php endif; ?></dd>
    <dt>Sleutel</dt><dd><?= e(Templates::EXPORT[$t['export']]) ?><?= $t['win_noexport'] ? ' · in Windows niet-exporteerbaar importeren' : '' ?></dd>
    <dt>Goedkeuring</dt><dd><?= $t['approval'] === 'auto' ? 'automatisch — het certificaat wordt direct uitgegeven' : 'een goedkeurder moet de aanvraag goedkeuren' ?></dd>
  </dl>
  <div class="row">
    <div><label>Geldigheid <span class="hint">dagen · standaard <?= (int)$t['days'] ?>, max. <?= (int)$t['max_days'] ?></span></label>
      <input type="number" name="days" min="1" max="<?= (int)$t['max_days'] ?>" value="<?= (int)$t['days'] ?>"></div><div></div>
  </div>

  <div class="tabs">
    <?php if ($gen): ?><input type="radio" name="mode" value="generate" id="m-gen" checked><label for="m-gen">Sleutel laten maken door portal</label><?php endif; ?>
    <?php if ($csrOk): ?><input type="radio" name="mode" value="csr" id="m-csr" <?= $gen ? '' : 'checked' ?>><label for="m-csr">Eigen CSR uploaden</label><?php endif; ?>

    <?php if ($gen): ?>
    <div class="tab tab-gen">
      <div class="row">
        <div><label>Common Name (CN)</label><input type="text" name="cn" value="<?= e(mb_substr((string)($_GET['cn'] ?? ''), 0, 255)) ?>" placeholder="<?= e($t['san']['email'] && !$t['san']['dns'] ? 'Jan Jansen of jan@thuis.lan' : 'nas.' . ($t['domains'][0] ?? 'thuis.lan')) ?>"></div>
        <div><label>Sleuteltype</label><select name="key_type">
          <?php foreach ($t['key_types'] as $k): ?><option value="<?= $k ?>" <?= $k === $t['key_default'] ? 'selected' : '' ?>><?= Crypto::KEY_TYPES[$k] ?></option><?php endforeach; ?></select></div>
      </div>
      <?php if ($sanTypes): ?>
      <label>SAN's <span class="hint"><?= e(implode(', ', $sanTypes)) ?>, gescheiden door komma of spatie<?= $t['san']['cn_as_san'] ? '. De CN wordt automatisch toegevoegd.' : '' ?></span></label>
      <input type="text" name="sans" value="<?= e(mb_substr((string)($_GET['sans'] ?? ''), 0, 500)) ?>" placeholder="<?= e($t['san']['dns'] ? 'nas.' . ($t['domains'][0] ?? 'thuis.lan') . ($t['san']['ip'] ? ', 192.168.2.10' : '') : 'jan@' . ($t['domains'][0] ?? 'thuis.lan')) ?>">
      <?php endif; ?>
      <?php if (empty($user['uk_pub'])): ?>
      <div class="row">
        <div><label>Je accountwachtwoord <span class="hint">eenmalig nodig om je persoonlijke sleutelslot te maken</span></label><input type="password" name="account_password" autocomplete="current-password"></div><div></div>
      </div>
      <?php endif; ?>
      <p class="small mute">De privésleutel gaat direct versleuteld de <b>sleutelkluis</b> in. Jij opent hem met je accountwachtwoord;
        een beheerder alleen met de aparte kluissleutel. <?= $t['export'] === 'once'
          ? 'Bij dit template download je de sleutel <b>één keer</b>; daarna wordt hij van de server gewist.'
          : 'Na uitgifte download je sleutel + certificaat zo vaak als nodig. De sleutel wordt gewist bij intrekken en 30 dagen na verlopen.' ?></p>
      <div class="pv" data-pv="generate" hidden aria-live="polite"></div>
    </div>
    <?php endif; ?>
    <?php if ($csrOk): ?>
    <div class="tab tab-csr">
      <label>CSR (PEM)</label><textarea name="csr" placeholder="-----BEGIN CERTIFICATE REQUEST-----"></textarea>
      <label>of upload bestand</label><input type="file" name="csr_file" accept=".csr,.req,.pem,.txt">
      <p class="small mute">CN en SAN's komen uit de CSR. Toegestane sleutels: <?= e(implode(', ', array_map(fn($k) => Crypto::KEY_TYPES[$k], $t['key_types']))) ?>.
        Windows: <span class="mono">certreq -new</span>, Linux: <span class="mono">openssl req -new</span> of de <a href="/downloads">rzpki CLI</a>
        (<span class="mono">rzpki request --template <?= e($t['slug']) ?></span>).</p>
      <div class="pv" data-pv="csr" hidden aria-live="polite"></div>
    </div>
    <?php endif; ?>
  </div>
  <label>Notitie <span class="hint">optioneel, voor de goedkeurder</span></label><input type="text" name="note" maxlength="500">
  <div class="actions"><button class="primary" data-pv-submit><?= $t['approval'] === 'auto' ? 'Aanvragen en uitgeven' : 'Aanvraag indienen' ?></button>
    <span class="small err-c" data-pv-blocked hidden>Los eerst de problemen hierboven op.</span></div>
</form>
<?php endif; ?>
<?php if ($others): ?>
<div class="card" id="toegang"><h2>Andere templates</h2>
  <p class="small mute">Voor deze templates heb je (nog) geen rechten. Vraag toegang aan; een beheerder beslist.</p>
  <div class="tplpick">
  <?php foreach ($others as $x): $a = $acc[$x['id']] ?? null; ?>
    <div class="tplc off">
      <b><?= e($x['name']) ?></b><span class="small mute"><?= e($x['description']) ?></span>
      <span class="small"><?= e(Templates::ekuText($x)) ?> · <?= (int)$x['days'] ?> dagen</span>
      <?php if ($a && $a['status'] === 'pending'): ?>
        <span class="small"><span class="pill p-warn">aangevraagd</span> <?= fmt_ts((int)$a['created_at']) ?></span>
        <form method="post" action="/request/access/<?= (int)$a['id'] ?>/withdraw"><?= csrf_field() ?><button class="sm">Verzoek intrekken</button></form>
      <?php else: ?>
        <?php if ($a && $a['status'] === 'rejected'): ?><span class="small"><span class="pill p-err">afgewezen</span> door <?= e($a['decided_by']) ?><?= $a['decision_note'] ? ': ' . e($a['decision_note']) : '' ?></span><?php endif; ?>
        <details><summary class="btn sm">Toegang aanvragen</summary>
          <form method="post" action="/request/access/<?= (int)$x['id'] ?>"><?= csrf_field() ?>
            <label>Waarvoor heb je het nodig?</label><input type="text" name="reason" maxlength="500" required minlength="3" placeholder="bijv. certificaat voor mijn NAS">
            <div class="actions"><button class="primary sm">Aanvragen</button></div></form></details>
      <?php endif; ?>
    </div>
  <?php endforeach; ?>
  </div>
</div>
<?php endif; ?>
<?php $mine = array_filter($acc, fn($a) => $a['status'] === 'approved' && $a['expires_at']); if ($mine): ?>
<p class="small mute">Tijdelijke toegang: <?= e(implode(', ', array_map(fn($a) => Templates::get((int)$a['template_id'])['name'] . ' tot ' . fmt_ts((int)$a['expires_at'], false), $mine))) ?>.</p>
<?php endif; ?>
