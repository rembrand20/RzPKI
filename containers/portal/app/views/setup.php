<?php namespace RzPKI; $title = 'Eerste installatie'; ?>
<div class="narrow card">
  <h1>Welkom bij Rz//PKI</h1>
  <p class="mute">Maak het eerste beheerdersaccount aan. Daarna vul je de PKI-instellingen in en installeer je de root en intermediate vanuit het portal.</p>
  <form method="post" action="/setup"><?= csrf_field() ?>
    <label>Gebruikersnaam</label><input type="text" name="username" value="admin" required>
    <label>Volledige naam</label><input type="text" name="fullname">
    <label>E-mail</label><input type="email" name="email" required>
    <label>Wachtwoord <span class="hint">min. 12 tekens</span></label><input type="password" name="password" minlength="12" required>
    <label>Herhaal wachtwoord</label><input type="password" name="password2" minlength="12" required>
    <div class="actions"><button class="primary">Account aanmaken</button></div>
  </form>
</div>
