<?php namespace RzPKI; $title = 'Instellingen';
$lockedFor = fn($lock) => ($lock === 'root' || $lock === 'pki') ? $s['root_installed'] === '1' : ($lock === 'ica' ? $s['ica_installed'] === '1' : false);
$opts = ['root_key' => ['rsa4096' => 'RSA 4096', 'ec384' => 'ECDSA P-384'],
         'ica_key' => ['rsa3072' => 'RSA 3072', 'rsa4096' => 'RSA 4096', 'ec256' => 'ECDSA P-256', 'ec384' => 'ECDSA P-384']];
$groups = ['Algemeen' => ['fqdn', 'org', 'country'], 'Root CA (offline)' => ['root_cn', 'root_key', 'root_days', 'root_crl_days'],
  'Intermediate CA' => ['ica_cn', 'ica_key', 'ica_days', 'name_constraints'],
  'Geldigheid uitgegeven certificaten' => ['acme_days', 'web_days', 'client_days', 'code_days']];
$hints = ['fqdn' => 'Maak in AdGuard een DNS-rewrite naar deze server. Wordt de publicatie-URL (http://fqdn/ca, /crl).',
  'name_constraints' => 'bijv. permitted;DNS:.thuis.example.nl,permitted;IP:192.168.2.0/255.255.255.0 — leeg = geen beperking',
  'root_crl_days' => 'De root-CRL moet binnen deze periode vernieuwd worden (root kort aanzetten).'];
?>
<h1>Instellingen</h1>
<p class="mute">Deze instellingen worden gebruikt bij het installeren van de root en intermediate. Velden met 🔒 liggen vast na installatie.</p>
<form method="post" action="/settings"><?= csrf_field() ?>
<?php foreach ($groups as $g => $keys): ?>
<div class="card"><h2><?= e($g) ?></h2><div class="row">
<?php foreach ($keys as $k): [$label, $lock] = $fields[$k]; $locked = $lockedFor($lock); ?>
  <div><label><?= e($label) ?><?= $locked ? ' 🔒' : '' ?></label>
  <?php if (isset($opts[$k])): ?>
    <select name="<?= $k ?>" <?= $locked ? 'disabled' : '' ?>><?php foreach ($opts[$k] as $v => $l): ?><option value="<?= $v ?>" <?= $s[$k] === $v ? 'selected' : '' ?>><?= $l ?></option><?php endforeach; ?></select>
    <?php if ($locked): ?><input type="hidden" name="<?= $k ?>" value="<?= e($s[$k]) ?>"><?php endif; ?>
  <?php else: ?>
    <input type="text" name="<?= $k ?>" value="<?= e($s[$k]) ?>" <?= $locked ? 'readonly' : '' ?>>
  <?php endif; ?>
  <?php if (isset($hints[$k])): ?><div class="hint"><?= e($hints[$k]) ?></div><?php endif; ?></div>
<?php endforeach; ?>
</div></div>
<?php endforeach; ?>
<div class="card"><h2>Goedkeuring</h2>
  <label class="check"><input type="checkbox" name="allow_self_approve" <?= $s['allow_self_approve'] === '1' ? 'checked' : '' ?>> Goedkeurders mogen hun eigen aanvragen goedkeuren (uit = vier-ogenprincipe)</label>
</div>
<div class="actions"><button class="primary">Opslaan</button> <a class="btn" href="/pki">Naar PKI-installatie →</a></div>
</form>
