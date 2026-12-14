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
<div class="card" id="mail"><h2>E-mail (SMTP)</h2>
  <p class="mute">Voor meldingen per mail. Laat de server leeg om geen mail te sturen. Een mailserver met een certificaat van deze PKI wordt ook vertrouwd.</p>
  <div class="row">
    <div><label>SMTP-server</label><input type="text" name="smtp_host" value="<?= e($old['smtp_host'] ?? $s['smtp_host']) ?>" placeholder="smtp.example.nl"></div>
    <div><label>Beveiliging</label><select name="smtp_security"><?php foreach (Mailer::SECURITY as $v => $l): ?><option value="<?= $v ?>" <?= ($old['smtp_security'] ?? $s['smtp_security']) === $v ? 'selected' : '' ?>><?= e($l) ?></option><?php endforeach; ?></select></div>
    <div><label>Poort</label><input type="number" name="smtp_port" min="1" max="65535" value="<?= e($old['smtp_port'] ?? $s['smtp_port']) ?>"></div>
    <div><label>Gebruikersnaam</label><input type="text" name="smtp_user" autocomplete="off" value="<?= e($old['smtp_user'] ?? $s['smtp_user']) ?>"><div class="hint">Leeg = zonder inloggen.</div></div>
    <div><label>Wachtwoord</label><input type="password" name="smtp_pass" autocomplete="new-password" placeholder="<?= $s['smtp_pass'] !== '' ? '•••••••• (opgeslagen)' : '' ?>">
      <div class="hint">Leeg laten = huidige houden. Wordt versleuteld opgeslagen.<?php if ($s['smtp_pass'] !== ''): ?> <label class="check inl"><input type="checkbox" name="smtp_pass_clear"> wissen</label><?php endif; ?></div></div>
    <div><label>Afzender (e-mailadres)</label><input type="email" name="smtp_from" value="<?= e($old['smtp_from'] ?? $s['smtp_from']) ?>" placeholder="pki@example.nl"></div>
    <div><label>Afzendernaam</label><input type="text" name="smtp_from_name" value="<?= e($old['smtp_from_name'] ?? $s['smtp_from_name']) ?>" placeholder="<?= e(Brand::NAME) ?>"></div>
  </div>
  <label class="check"><input type="checkbox" name="smtp_verify" <?= ($old['smtp_verify'] ?? $s['smtp_verify']) === '1' ? 'checked' : '' ?>> Certificaat van de mailserver controleren (aanbevolen)</label>
  <?php $pw = Mailer::portWarning($old['smtp_security'] ?? $s['smtp_security'], (int)($old['smtp_port'] ?? $s['smtp_port'])); ?>
  <p class="flash warn" id="smtp-portwarn" <?= $pw === '' ? 'hidden' : '' ?>><?= e($pw) ?></p>
  <h3>Testen</h3>
  <p class="hint">Stuurt een testmail met de waarden hierboven, ook als je ze nog niet hebt opgeslagen. Er wordt niets opgeslagen.</p>
  <div class="row">
    <div><label>Testmail naar</label><input type="email" name="mail_test_to" value="<?= e($old['mail_test_to'] ?? '') ?>" placeholder="<?= e($user['email'] ?: 'naam@example.nl') ?>"><div class="hint">Leeg = je eigen adres<?= $user['email'] ? ' (' . e($user['email']) . ')' : '' ?>.</div></div>
  </div>
  <div class="actions"><button formaction="/settings/mailtest" formnovalidate>Testmail sturen</button></div>
  <?php if ($mailTest): $mt = $mailTest; ?>
  <div class="flash <?= $mt['ok'] ? 'ok' : 'err' ?>" id="mail-result" style="white-space:normal">
    <?php if ($mt['ok']): ?>
    <div><strong>Verstuurd.</strong> De mailserver heeft de testmail naar <?= e($mt['to']) ?> aangenomen<?= $mt['reply'] !== '' ? ': ' . e($mt['reply']) : '' ?>.</div>
    <div class="small">Komt hij niet binnen? Kijk in de spammap. De server heeft hem aangenomen, dus een probleem zit dan verderop (spamfilter, SPF/DKIM, doorsturen).</div>
    <?php else: ?>
    <div><strong>Mislukt.</strong> <?= e($mt['error']) ?></div>
    <?php if ($mt['hint'] !== ''): ?><div style="margin-top:6px"><strong>Tip:</strong> <?= e($mt['hint']) ?></div><?php endif; ?>
    <?php endif; ?>
    <?php if (!$mt['saved']): ?><div class="small" style="margin-top:6px">Let op: deze test gebruikte waarden die nog niet zijn opgeslagen. Klik op Opslaan om ze te bewaren.</div><?php endif; ?>
    <?php if ($mt['log']): ?><details <?= $mt['ok'] ? '' : 'open' ?>><summary>Gesprek met de mailserver</summary><pre><?= e(implode("\n", $mt['log'])) ?></pre></details><?php endif; ?>
  </div>
  <?php endif; ?>
  <h3>Meldingen</h3>
  <?php foreach (Mailer::NOTIFY as $k => $l): ?>
  <label class="check"><input type="checkbox" name="<?= $k ?>" <?= $s[$k] === '1' ? 'checked' : '' ?>> <?= e($l) ?></label>
  <?php endforeach; ?>
  <p class="hint">Meldingen gaan naar het e-mailadres dat bij de gebruiker staat (Gebruikers of Mijn account).</p>
  <?php if ($mailLog): ?>
  <details><summary>Laatst verstuurde mails (<?= count($mailLog) ?>)</summary>
  <div class="tbl"><table><tr><th>Tijd</th><th>Soort</th><th>Details</th></tr>
  <?php foreach ($mailLog as $m): ?><tr><td class="small"><?= e(date('d-m-Y H:i', (int)$m['ts'])) ?></td>
    <td><?= $m['action'] === 'mail_failed' || str_contains((string)$m['detail'], 'MISLUKT') ? '<span class="err-c">mislukt</span>' : '<span class="ok-c">verstuurd</span>' ?><?= $m['action'] === 'mail_test' ? ' <span class="mute small">(test)</span>' : '' ?></td>
    <td class="small mono"><?= e((string)$m['detail']) ?></td></tr><?php endforeach; ?>
  </table></div></details>
  <?php endif; ?>
  <div class="actions"><button class="primary">Opslaan</button></div>
</div>
<div class="card" id="pushover"><h2>Pushover (pushmeldingen)</h2>
  <p class="mute">Meldingen op je telefoon via <a href="https://pushover.net" target="_blank" rel="noopener">Pushover</a>, naast de mail. Maak in Pushover een
    applicatie aan (Your Applications → Create an Application) voor het API-token; de gebruikerssleutel staat op je dashboard. Een groepssleutel kan ook.</p>
  <div class="row">
    <div><label>API-token (applicatie)</label><input type="password" name="po_token" autocomplete="new-password" maxlength="30" placeholder="<?= $s['po_token'] !== '' ? '•••••••• (opgeslagen)' : '30 letters en cijfers' ?>">
      <div class="hint">Leeg laten = huidige houden. Versleuteld opgeslagen.<?php if ($s['po_token'] !== ''): ?> <label class="check inl"><input type="checkbox" name="po_token_clear"> wissen</label><?php endif; ?></div></div>
    <div><label>Gebruikers- of groepssleutel</label><input type="password" name="po_user" autocomplete="new-password" maxlength="30" placeholder="<?= $s['po_user'] !== '' ? '•••••••• (opgeslagen)' : '30 letters en cijfers' ?>">
      <div class="hint">Leeg laten = huidige houden.<?php if ($s['po_user'] !== ''): ?> <label class="check inl"><input type="checkbox" name="po_user_clear"> wissen</label><?php endif; ?></div></div>
    <div><label>Apparaat <span class="hint">optioneel</span></label><input type="text" name="po_device" value="<?= e($old['po_device'] ?? $s['po_device']) ?>" placeholder="iphone">
      <div class="hint">Leeg = al je apparaten.</div></div>
  </div>
  <h3>Welke meldingen</h3>
  <?php foreach (Pushover::KINDS as $k => [, $prio]): ?>
  <label class="check"><input type="checkbox" name="po_<?= $k ?>" <?= $s['po_' . $k] === '1' ? 'checked' : '' ?>> <?= e(Mailer::NOTIFY[$k]) ?><?= $prio > 0 ? ' <span class="pill p-warn">hoge prioriteit</span>' : ($prio < 0 ? ' <span class="pill p-mute">stil</span>' : '') ?></label>
  <?php endforeach; ?>
  <p class="hint">Pushover gaat naar één ontvanger (jij als beheerder), ook als de mail uit staat. Het portal heeft daarvoor uitgaand verkeer naar api.pushover.net nodig.</p>
  <?php if ($s['po_last_error'] !== ''): ?><p class="small err-c">Laatste fout: <?= e($s['po_last_error']) ?></p><?php endif; ?>
  <div class="actions"><button formaction="/settings/pushtest" formnovalidate>Testmelding sturen</button> <button class="primary">Opslaan</button></div>
  <?php if ($pushTest): ?><div class="flash <?= $pushTest['ok'] ? 'ok' : 'err' ?>" id="push-result">
    <?= $pushTest['ok'] ? '<strong>Verstuurd.</strong> Pushover heeft de testmelding aangenomen.' : '<strong>Mislukt.</strong> ' . e($pushTest['error']) ?></div><?php endif; ?>
</div>
<div class="card" id="ha"><h2>Home Assistant</h2>
  <p class="mute">Stuurt elke 5 minuten de status van <?= e(Brand::NAME) ?> naar Home Assistant als sensoren: certificaten die bijna verlopen, de root-CRL, of de CA draait, problemen op het netwerk, de laatste backup en updates. In Home Assistant hoef je niets in te stellen.</p>
  <label class="check"><input type="checkbox" name="ha_enabled" <?= ($old['ha_enabled'] ?? $s['ha_enabled']) === '1' ? 'checked' : '' ?>> Koppeling aan</label>
  <div class="row">
    <div><label>Adres van Home Assistant</label><input type="text" name="ha_url" value="<?= e($old['ha_url'] ?? $s['ha_url']) ?>" placeholder="http://homeassistant.thuis.lan:8123"></div>
    <div><label>Langlevend toegangstoken</label><input type="password" name="ha_token" autocomplete="new-password" placeholder="<?= $s['ha_token'] !== '' ? '•••••••• (opgeslagen)' : '' ?>">
      <div class="hint">In Home Assistant: je profiel → Beveiliging → Langlevende toegangstokens → Token aanmaken. Wordt versleuteld opgeslagen.<?php if ($s['ha_token'] !== ''): ?> <label class="check inl"><input type="checkbox" name="ha_token_clear"> wissen</label><?php endif; ?></div></div>
  </div>
  <label class="check"><input type="checkbox" name="ha_verify" <?= ($old['ha_verify'] ?? $s['ha_verify']) === '1' ? 'checked' : '' ?>> Certificaat van Home Assistant controleren (bij https; een certificaat van deze PKI wordt vertrouwd)</label>
  <?php if ($s['ha_enabled'] === '1'): ?><p class="small <?= $s['ha_last_error'] !== '' ? 'err-c' : 'mute' ?>"><?= $s['ha_last_error'] !== ''
      ? 'Laatste poging mislukt (' . fmt_ts((int)$s['ha_last_error_at']) . '): ' . e($s['ha_last_error'])
      : ((int)$s['ha_last_ok'] ? 'Laatst bijgewerkt: ' . fmt_ts((int)$s['ha_last_ok']) . '.' : 'Nog niet bijgewerkt; dat gebeurt binnen 5 minuten.') ?></p><?php endif; ?>
  <div class="actions"><button formaction="/settings/hatest" formnovalidate>Nu versturen (test)</button> <button class="primary">Opslaan</button></div>
  <?php if ($haTest): ?><div class="flash <?= $haTest['ok'] ? 'ok' : 'err' ?>" id="ha-result" style="white-space:normal">
    <?php if ($haTest['ok']): ?><strong>Gelukt.</strong> <?= count($haTest['sensors']) ?> sensoren bijgewerkt in Home Assistant:<div class="mono small"><?= e(implode(', ', $haTest['sensors'])) ?></div>
    <?php else: ?><strong>Mislukt.</strong> <?= e($haTest['error']) ?><?php endif; ?></div><?php endif; ?>
  <details><summary>Sensoren en voorbeelden voor Home Assistant</summary>
    <p class="small">Sensoren: <code>binary_sensor.rzpki_ok</code> (aan = er is een probleem; de lijst staat in het attribuut <em>problemen</em>), <code>binary_sensor.rzpki_ca_online</code>,
    <code>sensor.rzpki_bijna_verlopen</code>, <code>sensor.rzpki_eerstvolgend_verloop</code> (dagen), <code>sensor.rzpki_root_crl_dagen</code>, <code>sensor.rzpki_netwerk_problemen</code>,
    <code>sensor.rzpki_certificaten_geldig</code>, <code>sensor.rzpki_wachten_op_goedkeuring</code>, <code>sensor.rzpki_laatste_backup</code>, <code>binary_sensor.rzpki_update</code>.</p>
    <p class="small">Melding op je telefoon als er iets mis is (automation in YAML):</p>
<pre>alias: RzPKI probleem
triggers:
  - trigger: state
    entity_id: binary_sensor.rzpki_ok
    to: "on"
actions:
  - action: notify.mobile_app_jouw_telefoon
    data:
      title: RzPKI
      message: "{{ state_attr('binary_sensor.rzpki_ok', 'problemen') | join(' ') }}"</pre>
    <p class="small">Deze sensoren bestaan tot Home Assistant opnieuw start; binnen 5 minuten zijn ze terug. Liever zelf ophalen? <code>GET https://<?= e($s['fqdn']) ?>/api/v1/status</code> met een API-token van een beheerder (ACME &amp; CLI → API-tokens) geeft hetzelfde als JSON, bijvoorbeeld voor een <code>rest</code>-sensor.</p>
  </details>
</div>
<div class="actions"><button class="primary">Opslaan</button> <button name="go" value="pki">Opslaan en naar PKI-installatie →</button></div>
</form>
