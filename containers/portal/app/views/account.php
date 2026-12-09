<?php namespace RzPKI; $title = 'Account'; ?>
<h1>Mijn account</h1>
<div class="card narrow">
  <dl><dt>Gebruiker</dt><dd><?= e($user['username']) ?></dd><dt>Rol</dt><dd><?= e(App::ROLES[$user['role']]) ?></dd></dl>
  <h2>Wachtwoord wijzigen</h2>
  <form method="post" action="/account"><?= csrf_field() ?>
    <label>Huidig wachtwoord</label><input type="password" name="current" required>
    <label>Nieuw wachtwoord</label><input type="password" name="new" minlength="12" required>
    <label>Herhaal</label><input type="password" name="new2" minlength="12" required>
    <div class="actions"><button class="primary">Wijzigen</button> <a class="btn" href="/tokens">API-tokens beheren</a></div>
  </form>
</div>
