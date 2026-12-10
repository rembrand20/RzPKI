<?php namespace RzPKI; $title = 'Tweestapsverificatie';
$pkHere = $mfa['passkeys'] > 0 && $pkOk; ?>
<div class="narrow card">
  <h1>Tweestapsverificatie</h1>
  <p class="mute">Je wachtwoord klopt. Bevestig nu dat jij het bent.</p>
  <?php if ($pkHere): ?>
  <button type="button" class="pk-btn<?= $mfa['totp'] ? '' : ' primary' ?>" data-passkey-login hidden>
    <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="8" r="4"/><path d="M2 21a7 7 0 0 1 11-5.7"/><circle cx="18" cy="13" r="2.5"/><path d="M18 15.5V21l1.5-1.2M18 18.5h1.5"/></svg>
    Bevestigen met passkey</button>
  <p class="pk-err flash err" hidden></p>
  <?php endif; ?>
  <?php if ($mfa['totp']): ?>
  <?php if ($pkHere): ?><div class="or"><span>of</span></div><?php endif; ?>
  <form method="post" action="/login/2fa"><?= csrf_field() ?>
    <input type="hidden" name="method" value="totp">
    <label>Code uit je authenticator-app</label>
    <input type="text" name="code" class="otp" inputmode="numeric" pattern="[0-9 ]{6,7}" maxlength="7" autocomplete="one-time-code" autofocus required placeholder="000000">
    <div class="actions"><button class="primary">Bevestigen</button></div>
  </form>
  <?php elseif (!$pkHere): ?>
  <div class="flash warn">Je account gebruikt een passkey, maar die werkt alleen via
    <a href="https://<?= e($s['fqdn']) ?>/login">https://<?= e($s['fqdn']) ?></a>. Ga daarheen, of gebruik hieronder een herstelcode.</div>
  <?php endif; ?>
  <details<?= (!$mfa['totp'] && !$pkHere) ? ' open' : '' ?>><summary>Telefoon of sleutel kwijt? Gebruik een herstelcode</summary>
    <form method="post" action="/login/2fa"><?= csrf_field() ?>
      <input type="hidden" name="method" value="recovery">
      <label>Herstelcode</label>
      <input type="text" name="code" class="mono" autocomplete="off" placeholder="xxxxx-xxxxx" required>
      <div class="actions"><button>Inloggen met herstelcode</button></div>
      <p class="small mute">Elke herstelcode werkt één keer. Geen codes meer? Vraag een beheerder om je tweestapsverificatie te wissen.</p>
    </form>
  </details>
  <p class="small"><a href="/logout">Annuleren</a></p>
</div>
