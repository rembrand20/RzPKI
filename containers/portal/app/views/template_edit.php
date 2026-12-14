<?php namespace RzPKI; $new = empty($t['id']); $title = $new ? 'Nieuw template' : $t['name'];
$chk = fn(bool $on) => $on ? ' checked' : ''; $ica = (int)$s['ica_days'] ?: 3650; ?>
<h1><?= $new ? 'Nieuw template' : 'Template: ' . e($t['name']) ?></h1>
<p><a href="/templates">← Templates</a></p>
<form method="post" action="<?= $new ? '/templates' : '/templates/' . (int)$t['id'] ?>" class="card tplform" data-dirty-warn><?= csrf_field() ?>
<fieldset><legend>Algemeen</legend>
  <div class="row">
    <div><label>Naam</label><input type="text" name="name" maxlength="64" required value="<?= e($t['name']) ?>"></div>
    <div><label>Code <span class="hint">voor de CLI/API, bijv. <span class="mono">web</span> · kleine letters, cijfers, -</span></label>
      <input type="text" name="slug" maxlength="16" required pattern="[a-z0-9][a-z0-9\-]{0,15}" value="<?= e($t['slug']) ?>"></div>
  </div>
  <label>Omschrijving</label><input type="text" name="description" maxlength="300" value="<?= e($t['description']) ?>">
  <label class="check"><input type="checkbox" name="active"<?= $chk($t['active']) ?>> Actief (te kiezen bij aanvragen)</label>
</fieldset>

<fieldset><legend>Wie mag het gebruiken</legend>
  <div class="checks"><?php foreach (App::ROLES as $k => $l): ?><label><input type="checkbox" name="roles[]" value="<?= $k ?>"<?= $chk(in_array($k, $t['roles'], true)) ?>> <?= e($l) ?></label><?php endforeach; ?></div>
  <div class="row">
    <div><label>Ook toestaan <span class="hint">gebruikersnamen, ook als hun rol niet aangevinkt is</span></label><input type="text" name="allow_users" value="<?= e(implode(', ', $t['allow_users'])) ?>" placeholder="jan, piet"></div>
    <div><label>Uitsluiten <span class="hint">gebruikersnamen, ook als hun rol wel aangevinkt is; zij kunnen ook geen toegang aanvragen</span></label><input type="text" name="deny_users" value="<?= e(implode(', ', $t['deny_users'])) ?>"></div>
  </div>
  <label class="check"><input type="checkbox" name="requestable"<?= $chk($t['requestable']) ?>> <span>Wie geen recht heeft, ziet het template en kan toegang aanvragen (uit = verborgen)</span></label>
  <?php if (!empty($grants)): ?>
  <p class="small">Toegang op verzoek: <?php foreach ($grants as $i => $g): ?><?= $i ? ', ' : '' ?><b><?= e($g['username']) ?></b><?= $g['expires_at'] ? ' (tot ' . fmt_ts((int)$g['expires_at'], false) . ')' : '' ?><?php endforeach; ?>
    · <a href="/templates#toegang">beheren</a></p>
  <?php endif; ?>
  <label>Goedkeuring</label>
  <div class="radio"><label><input type="radio" name="approval" value="manual"<?= $chk($t['approval'] !== 'auto') ?>> Handmatig (goedkeurder)</label>
    <label><input type="radio" name="approval" value="auto"<?= $chk($t['approval'] === 'auto') ?>> Automatisch uitgeven</label></div>
</fieldset>

<fieldset><legend>Geldigheid</legend>
  <div class="row">
    <div><label>Standaard <span class="hint">dagen</span></label><input type="number" name="days" min="1" max="<?= $ica ?>" value="<?= (int)$t['days'] ?>"></div>
    <div><label>Maximum <span class="hint">de aanvrager mag korter kiezen · max. <?= $ica ?> (intermediate)</span></label><input type="number" name="max_days" min="1" max="<?= $ica ?>" value="<?= (int)$t['max_days'] ?>"></div>
    <div><label>Waarschuwen <span class="hint">dagen voor verlopen</span></label><input type="number" name="warn_days" min="1" max="365" value="<?= (int)$t['warn_days'] ?>"></div>
  </div>
</fieldset>

<fieldset><legend>Doel (Extended Key Usage)</legend>
  <div class="checks"><?php foreach (Templates::EKU as $k => $l): ?><label><input type="checkbox" name="eku[]" value="<?= $k ?>"<?= $chk(in_array($k, $t['eku'], true)) ?>> <?= e($l) ?></label><?php endforeach; ?></div>
  <p class="small mute">Key Usage wordt automatisch goed gezet (RSA: digitale handtekening + sleutelversleuteling; EC en alleen ondertekenen: digitale handtekening).</p>
</fieldset>

<fieldset><legend>Naam en SAN's</legend>
  <div class="checks">
    <label><input type="checkbox" name="san_dns"<?= $chk($t['san']['dns']) ?>> DNS-namen</label>
    <label><input type="checkbox" name="san_ip"<?= $chk($t['san']['ip']) ?>> IP-adressen</label>
    <label><input type="checkbox" name="san_email"<?= $chk($t['san']['email']) ?>> E-mailadressen</label>
    <label><input type="checkbox" name="san_required"<?= $chk($t['san']['required']) ?>> Minimaal één SAN verplicht</label>
    <label><input type="checkbox" name="san_cn_as_san"<?= $chk($t['san']['cn_as_san']) ?>> CN automatisch als SAN</label>
    <label><input type="checkbox" name="san_wildcard"<?= $chk($t['san']['wildcard']) ?>> Wildcards (*.domein)</label>
  </div>
  <label class="check"><input type="checkbox" name="restrict_domains"<?= $chk($t['restrict_domains']) ?>> Alleen deze domeinen <span class="hint">(geldt voor DNS-namen en e-maildomeinen; subdomeinen mogen)</span></label>
  <input type="text" name="domains" value="<?= e(implode(', ', $t['domains'])) ?>" placeholder="thuis.lan, example.nl">
  <?php $cas = Cas::all(true); ?>
  <label>Intermediate <span class="hint">welke CA tekent · zijn name constraints gelden daarnaast altijd</span></label>
  <select name="ca"><?php if (!$cas): ?><option value="">standaard</option><?php endif; ?><?php foreach ($cas as $slug => $ca): ?>
    <option value="<?= e($slug) ?>"<?= ($t['ca'] ?? '') === $slug ? ' selected' : '' ?>><?= e($ca['label'] . ' — ' . Cas::ncText($ca)) ?></option>
  <?php endforeach; ?><?php if (($t['ca'] ?? '') !== '' && !isset($cas[$t['ca']])): ?><option value="" selected>(<?= e($t['ca']) ?> is niet actief — standaard)</option><?php endif; ?></select>
  <label>Vaste onderwerpvelden <span class="hint">leeg = niet opnemen; Organisatie leeg = "<?= e($s['org']) ?>"</span></label>
  <div class="row">
    <div><label class="small">Organisatie (O)</label><input type="text" name="subj_o" maxlength="64" value="<?= e($t['subject']['o']) ?>"></div>
    <div><label class="small">Afdeling (OU)</label><input type="text" name="subj_ou" maxlength="64" value="<?= e($t['subject']['ou']) ?>"></div>
    <div><label class="small">Land (C)</label><input type="text" name="subj_c" maxlength="2" value="<?= e($t['subject']['c']) ?>" placeholder="NL"></div>
    <div><label class="small">Plaats (L)</label><input type="text" name="subj_l" maxlength="64" value="<?= e($t['subject']['l']) ?>"></div>
    <div><label class="small">Provincie (ST)</label><input type="text" name="subj_st" maxlength="64" value="<?= e($t['subject']['st']) ?>"></div>
  </div>
</fieldset>

<fieldset><legend>Sleutel</legend>
  <label>Toegestane sleuteltypen</label>
  <div class="checks"><?php foreach (Crypto::KEY_TYPES as $k => $l): ?><label><input type="checkbox" name="key_types[]" value="<?= $k ?>"<?= $chk(in_array($k, $t['key_types'], true)) ?>> <?= e($l) ?></label><?php endforeach; ?></div>
  <div class="row">
    <div><label>Standaard</label><select name="key_default"><?php foreach (Crypto::KEY_TYPES as $k => $l): ?><option value="<?= $k ?>"<?= $k === $t['key_default'] ? ' selected' : '' ?>><?= e($l) ?></option><?php endforeach; ?></select></div>
    <div><label>Wie maakt de sleutel</label><select name="key_source"><?php foreach (Templates::KEY_SOURCE as $k => $l): ?><option value="<?= $k ?>"<?= $k === $t['key_source'] ? ' selected' : '' ?>><?= e($l) ?></option><?php endforeach; ?></select></div>
  </div>
  <label>Exporteerbaar</label>
  <div class="radio" style="flex-direction:column;gap:0"><?php foreach (Templates::EXPORT as $k => $l): ?><label><input type="radio" name="export" value="<?= $k ?>"<?= $chk($t['export'] === $k) ?>> <?= e($l) ?></label><?php endforeach; ?></div>
  <label class="check"><input type="checkbox" name="win_noexport"<?= $chk($t['win_noexport']) ?>> <span>In Windows <b>niet-exporteerbaar</b> importeren
    <span class="hint">toont het juiste PowerShell-commando bij de download; daarna kan niemand de sleutel er in Windows nog uithalen</span></span></label>
</fieldset>

<fieldset><legend>Extensies</legend>
  <label class="check"><input type="checkbox" checked disabled> CRL-adres (altijd)</label>
  <label class="check"><input type="checkbox" name="aia"<?= $chk($t['aia']) ?>> AIA: adres van de intermediate
    <span class="hint">clients halen de intermediate zelf op als een server hem niet meestuurt (aanbevolen)</span></label>
</fieldset>

<fieldset><legend>Standaard bij downloaden</legend>
  <div class="checks"><?php foreach (['crt' => 'Certificaat', 'ica' => 'Intermediate', 'root' => 'Root', 'pem' => 'PEM', 'pfx' => 'PFX', 'der' => 'DER', 'merge' => 'PEM samenvoegen'] as $k => $l): ?>
    <label><input type="checkbox" name="dl_<?= $k ?>"<?= $chk(!empty($t['dl'][$k])) ?>> <?= e($l) ?></label><?php endforeach; ?></div>
  <p class="small mute">Wat iemand zelf kiest, onthoudt de browser per template.</p>
</fieldset>
<div class="actions"><button class="primary"><?= $new ? 'Template aanmaken' : 'Opslaan' ?></button><a class="btn" href="/templates">Annuleren</a></div>
</form>
<?php if (!$new): ?>
<form method="post" action="/templates/<?= (int)$t['id'] ?>/delete" class="actions" data-confirm="Template verwijderen? Als het al gebruikt is, wordt het uitgezet."><?= csrf_field() ?>
  <button class="sm danger">Verwijderen</button></form>
<?php endif; ?>
