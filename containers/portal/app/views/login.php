<?php namespace RzPKI; $title = 'Inloggen'; ?>
<div class="narrow card">
  <h1>Inloggen</h1>
  <form method="post" action="/login"><?= csrf_field() ?>
    <input type="hidden" name="next" value="<?= e($next) ?>">
    <label>Gebruikersnaam</label><input type="text" name="username" autofocus autocomplete="username">
    <label>Wachtwoord</label><input type="password" name="password" autocomplete="current-password">
    <div class="actions"><button class="primary">Inloggen</button></div>
  </form>
</div>
