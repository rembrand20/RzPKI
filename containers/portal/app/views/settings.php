<?php namespace RzPKI; $title = 'Instellingen';
$lockedFor = fn($lock) => ($lock === 'root' || $lock === 'pki') ? $s['root_installed'] === '1' : ($lock === 'ica' ? $s['ica_installed'] === '1' : false);
$opts = ['root_key' => ['rsa4096' => 'RSA 4096', 'ec384' => 'ECDSA P-384'],
         'ica_key' => ['rsa3072' => 'RSA 3072', 'rsa4096' => 'RSA 4096', 'ec256' => 'ECDSA P-256', 'ec384' => 'ECDSA P-384']];
$groups = ['Algemeen' => ['fqdn', 'portal_sans', 'org', 'country'], 'Root CA (offline)' => ['root_cn', 'root_key', 'root_days', 'root_crl_days'],
  'Intermediate CA' => ['ica_cn', 'ica_key', 'ica_days', 'name_constraints'],
  'Geldigheid uitgegeven certificaten' => ['acme_days', 'web_days', 'client_days', 'code_days']];
$hints = ['fqdn' => 'Maak in AdGuard een DNS-rewrite naar deze server. Wordt de publicatie-URL (http://fqdn/ca, /crl).',
  'portal_sans' => 'Bijv. het vaste IP van deze server en een korte naam: 192.168.2.10, rl05. Komt naast de FQDN in het portal-certificaat; na opslaan wordt direct een nieuw certificaat uitgegeven. Passkeys werken alleen via de FQDN.',
  'name_constraints' => 'bijv. permitted;DNS:.thuis.example.nl,permitted;IP:192.168.2.0/255.255.255.0 — leeg = geen beperking',
  'root_crl_days' => 'De root-CRL moet binnen deze periode vernieuwd worden (root kort aanzetten).'];
?>
<h1>Instellingen</h1>
<p class="mute">Deze instellingen worden gebruikt bij het installeren van de root en intermediate. Velden met 🔒 liggen vast na installatie.</p>
<?php if ($s['root_installed'] !== '1' && $s['fqdn'] === App::DEFAULTS['fqdn']): ?>
<div class="flash warn">De instellingen staan nog op de standaardwaarden. Vul ze in en klik op <b>Opslaan</b> vóór je de root installeert.</div>
<?php endif; ?>
<form method="post" action="/settings" data-dirty-warn><?= csrf_field() ?>
<?php foreach ($groups as $g => $keys): ?>
<div class="card"><h2><?= e($g) ?></h2><div class="row">
<?php foreach ($keys as $k): [$label, $lock] = $fields[$k]; $locked = $lockedFor($lock); $val = $locked ? $s[$k] : ($old[$k] ?? $s[$k]); ?>
  <div><label><?= e($label) ?><?= $locked ? ' 🔒' : '' ?></label>
  <?php if (isset($opts[$k])): ?>
    <select name="<?= $k ?>" <?= $locked ? 'disabled' : '' ?>><?php foreach ($opts[$k] as $v => $l): ?><option value="<?= $v ?>" <?= $val === $v ? 'selected' : '' ?>><?= $l ?></option><?php endforeach; ?></select>
    <?php if ($locked): ?><input type="hidden" name="<?= $k ?>" value="<?= e($s[$k]) ?>"><?php endif; ?>
  <?php else: ?>
    <input type="text" name="<?= $k ?>" value="<?= e($val) ?>" <?= $locked ? 'readonly' : '' ?>>
  <?php endif; ?>
  <?php if (isset($hints[$k])): ?><div class="hint"><?= e($hints[$k]) ?></div><?php endif; ?></div>
<?php endforeach; ?>
</div></div>
<?php endforeach; ?>
<div class="card"><h2>Goedkeuring</h2>
  <label class="check"><input type="checkbox" name="allow_self_approve" <?= $s['allow_self_approve'] === '1' ? 'checked' : '' ?>> Goedkeurders mogen hun eigen aanvragen goedkeuren (uit = vier-ogenprincipe)</label>
</div>
<div class="card"><h2>Inloggen</h2>
  <label class="check"><input type="checkbox" name="mfa_admins" <?= $s['mfa_admins'] === '1' ? 'checked' : '' ?>> Tweestapsverificatie (passkey of authenticator-app) verplicht voor beheerders</label>
  <label class="check"><input type="checkbox" name="mfa_all" <?= $s['mfa_all'] === '1' ? 'checked' : '' ?>> Verplicht voor alle gebruikers</label>
  <p class="hint">Wie het verplicht is maar nog niet heeft ingesteld, gaat na het inloggen eerst naar zijn accountpagina om het in te stellen.</p>
</div>
<div class="actions"><button class="primary">Opslaan</button> <button name="go" value="pki">Opslaan en naar PKI-installatie →</button></div>
</form>
