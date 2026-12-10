<?php namespace RzPKI; $title = 'Gebruikers'; ?>
<h1>Gebruikers</h1>
<p><a href="/audit">Audit-log bekijken →</a></p>
<div class="card tbl"><table><tr><th>Gebruiker</th><th>Rol</th><th>Actief</th><th>2FA</th><th>Nieuw wachtwoord</th><th></th></tr>
<?php foreach ($users as $u): ?>
<tr><form method="post" action="/users/<?= e($u['username']) ?>"><?= csrf_field() ?>
  <td><?= e($u['username']) ?><div class="small mute"><?= e($u['fullname']) ?> <?= e($u['email']) ?></div></td>
  <td><select name="role"><?php foreach (App::ROLES as $k => $l): ?><option value="<?= $k ?>" <?= $u['role'] === $k ? 'selected' : '' ?>><?= $l ?></option><?php endforeach; ?></select></td>
  <td><input type="checkbox" name="active" <?= $u['active'] ? 'checked' : '' ?>></td>
  <td><?php $m = $u['mfa']; $parts = array_filter([$m['passkeys'] ? $m['passkeys'] . ' passkey' . ($m['passkeys'] > 1 ? 's' : '') : '', $m['totp'] ? 'app' : '']); ?>
    <?php if ($parts): ?><span class="pill p-ok"><?= e(implode(' + ', $parts)) ?></span>
      <label class="check small"><input type="checkbox" name="mfa_reset"> wissen</label>
    <?php elseif ($u['mfa_required']): ?><span class="pill p-warn">verplicht, nog niet ingesteld</span>
    <?php else: ?><span class="pill p-mute">uit</span><?php endif; ?></td>
  <td><input type="password" name="password" placeholder="ongewijzigd" autocomplete="new-password"></td>
  <td><button class="sm">Opslaan</button></td></form></tr>
<?php endforeach; ?></table></div>
<div class="card"><h2>Gebruiker toevoegen</h2>
<form method="post" action="/users"><?= csrf_field() ?><div class="row">
  <div><label>Gebruikersnaam</label><input type="text" name="username" required></div>
  <div><label>Naam</label><input type="text" name="fullname"></div>
  <div><label>E-mail</label><input type="email" name="email"></div>
  <div><label>Rol</label><select name="role"><?php foreach (App::ROLES as $k => $l): ?><option value="<?= $k ?>" <?= $k === 'requester' ? 'selected' : '' ?>><?= $l ?></option><?php endforeach; ?></select></div>
  <div><label>Wachtwoord</label><input type="password" name="password" minlength="12" required autocomplete="new-password"></div>
</div><div class="actions"><button class="primary">Toevoegen</button></div></form>
<p class="small mute">2FA wissen: voor als iemand de telefoon of passkey kwijt is. Die persoon logt daarna in met alleen het wachtwoord en moet (als het verplicht is) direct opnieuw instellen.</p>
<p class="small mute">Aanvrager: certificaten aanvragen · Goedkeurder: ook goedkeuren, intrekken en RPM's ondertekenen · Beheerder: alles.</p></div>
