<?php namespace RzPKI; $title = 'Account';
$on = $mfa['totp'] || $mfa['passkeys'] > 0;
$pwConfirm = function (string $action, string $button, string $danger = '') {
    echo '<form method="post" action="' . e($action) . '" class="pw-confirm">' . csrf_field()
        . '<input type="password" name="password" placeholder="Je wachtwoord ter bevestiging" autocomplete="current-password" required>'
        . '<button class="sm ' . $danger . '">' . e($button) . '</button></form>';
}; ?>
<h1>Mijn account</h1>
<div class="grid2">
<div>
<div class="card" id="mfa">
  <div class="mfa-head"><h2>Tweestapsverificatie</h2>
    <?= $on ? '<span class="pill p-ok">Aan</span>' : ($mfaRequired ? '<span class="pill p-err">Verplicht, nog niet ingesteld</span>' : '<span class="pill p-mute">Uit</span>') ?></div>
  <p class="small mute">Met een passkey log je in zonder wachtwoord. De authenticator-app vraagt na je wachtwoord om een code.
    Eén van beide is genoeg<?= $mfaRequired ? '; voor jouw account is het verplicht' : '' ?>.</p>

  <h3 class="mfa-sub"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="8" r="4"/><path d="M2 21a7 7 0 0 1 11-5.7"/><circle cx="18" cy="13" r="2.5"/><path d="M18 15.5V21l1.5-1.2M18 18.5h1.5"/></svg> Passkeys</h3>
  <?php if ($passkeys): ?>
  <ul class="pk-list"><?php foreach ($passkeys as $k): ?>
    <li><div><b><?= e($k['name']) ?></b><div class="small mute">toegevoegd <?= fmt_ts((int)$k['created_at'], false) ?> · <?= $k['last_used'] ? 'laatst gebruikt ' . fmt_ts((int)$k['last_used']) : 'nog niet gebruikt' ?></div></div>
      <details class="inline"><summary class="small">Verwijderen</summary><?php $pwConfirm('/account/passkey/' . (int)$k['id'] . '/delete', 'Verwijderen', 'danger'); ?></details></li>
  <?php endforeach; ?></ul>
  <?php endif; ?>
  <?php if ($pkOk): ?>
  <form class="pk-add" data-passkey-register><?= csrf_field() ?>
    <input type="text" name="name" maxlength="64" placeholder="Naam, bijv. MacBook of iPhone" required>
    <button class="<?= $on ? '' : 'primary' ?>">Passkey toevoegen</button>
  </form>
  <p class="pk-err flash err" hidden></p>
  <p class="small mute pk-nosupport" hidden>Deze browser ondersteunt geen passkeys.</p>
  <?php else: ?>
  <p class="small mute">Passkeys werken alleen via <a href="https://<?= e($s['fqdn']) ?>/account">https://<?= e($s['fqdn']) ?></a>;
    je bent nu op <span class="mono"><?= e(preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? '')) ?></span>.</p>
  <?php endif; ?>

  <h3 class="mfa-sub" id="totp"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M10 18h4"/><path d="M9 9.5h6M9 12.5h4"/></svg> Authenticator-app</h3>
  <?php if ($mfa['totp']): ?>
  <p><span class="pill p-ok">Gekoppeld</span> <span class="small mute">Bij inloggen met wachtwoord vragen we om een code.</span></p>
  <details><summary class="small">App ontkoppelen</summary><?php $pwConfirm('/account/totp/disable', 'Ontkoppelen', 'danger'); ?></details>
  <?php elseif ($totpSetup): ?>
  <div class="totp-setup">
    <div class="qr-box"><?= $totpSetup['qr'] ?></div>
    <div>
      <ol class="steps-ol">
        <li>Open je authenticator-app (Microsoft/Google Authenticator, Bitwarden, 1Password, Aegis…) en scan de QR-code.</li>
        <li>Lukt scannen niet? Voer deze sleutel in:<div class="secret mono" id="totp-secret"><?= e(trim(chunk_split($totpSetup['secret'], 4, ' '))) ?></div>
          <button type="button" class="sm" data-copy="totp-secret">Kopiëren</button></li>
        <li>Vul de code van 6 cijfers in die de app toont.</li>
      </ol>
      <form method="post" action="/account/totp/enable"><?= csrf_field() ?>
        <input type="text" name="code" class="otp" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" placeholder="000000" required autofocus>
        <div class="actions"><button class="primary">Koppelen</button></div>
      </form>
      <form method="post" action="/account/totp/cancel"><?= csrf_field() ?><button class="sm">Annuleren</button></form>
    </div>
  </div>
  <?php else: ?>
  <form method="post" action="/account/totp/start"><?= csrf_field() ?><button class="<?= $on || $pkOk ? '' : 'primary' ?>">App koppelen</button></form>
  <?php endif; ?>

  <?php if ($on): ?>
  <h3 class="mfa-sub"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 4h16v16H4z"/><path d="M8 9h8M8 13h8M8 17h5"/></svg> Herstelcodes</h3>
  <p class="small"><b><?= (int)$mfa['codes'] ?></b> van 10 over.<?= $mfa['codes'] <= 3 ? ' <span class="pill p-warn">Maak nieuwe aan</span>' : '' ?>
    <span class="mute">Gebruik er één als je je telefoon of passkey kwijt bent.</span></p>
  <details><summary class="small">Nieuwe herstelcodes maken (de oude vervallen)</summary><?php $pwConfirm('/account/codes', 'Nieuwe codes maken'); ?></details>
  <?php endif; ?>
</div>
</div>
<div>
<div class="card">
  <h2>Gegevens</h2>
  <dl><dt>Gebruiker</dt><dd><?= e($user['username']) ?></dd><dt>Rol</dt><dd><?= e(App::ROLES[$user['role']]) ?></dd></dl>
  <p><a class="btn" href="/tokens">API-tokens beheren</a></p>
  <p class="small mute">API-tokens (CLI, ACME, scripts) werken los van tweestapsverificatie.</p>
</div>
<div class="card">
  <h2>Wachtwoord wijzigen</h2>
  <form method="post" action="/account"><?= csrf_field() ?>
    <label>Huidig wachtwoord</label><input type="password" name="current" required autocomplete="current-password">
    <label>Nieuw wachtwoord</label><input type="password" name="new" minlength="12" required autocomplete="new-password">
    <label>Herhaal</label><input type="password" name="new2" minlength="12" required autocomplete="new-password">
    <div class="actions"><button class="primary">Wijzigen</button></div>
  </form>
</div>
</div>
</div>
