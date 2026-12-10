<?php namespace RzPKI; $title = 'Inloggen'; ?>
<div class="narrow card">
  <h1>Inloggen</h1>
  <form method="post" action="/login"><?= csrf_field() ?>
    <input type="hidden" name="next" value="<?= e($next) ?>">
    <label>Gebruikersnaam</label><input type="text" name="username" autofocus autocomplete="username">
    <label>Wachtwoord</label><input type="password" name="password" autocomplete="current-password">
    <div class="actions"><button class="primary">Inloggen</button></div>
  </form>
  <?php if ($pkOk): ?>
  <div class="or"><span>of</span></div>
  <button type="button" class="pk-btn" data-passkey-login data-next="<?= e($next) ?>" hidden>
    <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="8" r="4"/><path d="M2 21a7 7 0 0 1 11-5.7"/><circle cx="18" cy="13" r="2.5"/><path d="M18 15.5V21l1.5-1.2M18 18.5h1.5"/></svg>
    Inloggen met passkey</button>
  <p class="pk-err flash err" hidden></p>
  <?php elseif ($s['fqdn'] !== App::DEFAULTS['fqdn']): ?>
  <p class="small mute pk-hint">Inloggen met een passkey kan via <a href="https://<?= e($s['fqdn']) ?>/login">https://<?= e($s['fqdn']) ?></a>.</p>
  <?php endif; ?>
</div>
