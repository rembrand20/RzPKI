<?php namespace RzPKI; $title = 'Root vervangen';
$stage = (string)($state['stage'] ?? ''); $resume = $stage !== '';
$vi = $root['vault'] ?? []; $rootOpen = !empty($root['running']) && !empty($vi['plain']); ?>
<h1>Root CA vervangen</h1>

<?php if ($resume): ?>
<div class="flash warn"><b>Het vervangen van de root is onderbroken</b> (gestart <?= fmt_ts((int)($state['at'] ?? 0)) ?>).
  De oude root is al gearchiveerd<?= $stage !== 'archived' ? ' en de nieuwe root ' . e($s['root_cn']) . ' is gemaakt' : '' ?>.
  Vul hieronder de <b>nieuwe</b> passphrase in om verder te gaan; wat al gedaan is, wordt overgeslagen.</div>
<?php else: ?>
<div class="card">
  <h2>Wanneer gebruik je dit?</h2>
  <p>Als je de <b>passphrase van de root kwijt</b> bent. Zonder passphrase kan niemand de root-sleutel nog gebruiken: je kunt de
    root-CRL niet meer vernieuwen en geen intermediate meer tekenen. Dit maakt een <b>nieuwe root</b> en zet alles daarop over.</p>
  <h3>Wat er gebeurt</h3>
  <ol>
    <li><?= $backupKey !== '' ? 'Er wordt een volledige vangnet-backup gemaakt (versleuteld met je herstelsleutel).' : 'Geen vangnet-backup: je hebt nog geen <a href="/backup">herstelsleutel</a>. Maak die liever eerst.' ?></li>
    <li>De oude root wordt <b>gearchiveerd</b> in het root-volume, niet gewist.</li>
    <li>Er komt een nieuwe root met een nieuwe passphrase. Daarna download en controleer je weer een nieuwe vault-sleutel.</li>
    <li>De nieuwe root tekent de <b>bestaande intermediate-sleutel</b> opnieuw. step-ca herstart een paar seconden.</li>
    <li>Het portal krijgt een nieuw certificaat.</li>
  </ol>
  <h3>Wat blijft</h3>
  <ul>
    <li><b>Alle uitgegeven certificaten blijven geldig.</b> Ze passen onder de nieuwe root, omdat de intermediate-sleutel dezelfde blijft. Je hoeft niets opnieuw uit te geven.</li>
    <li>Gebruikers, templates, aanvragen, de sleutelkluis, ACME en de intermediate-CRL blijven zoals ze zijn.</li>
  </ul>
  <h3>Wat jij daarna moet doen</h3>
  <ul>
    <li><b>Zet de nieuwe root op al je apparaten</b> (Windows, telefoons, Home Assistant, browsers), naast de oude. Zie <a href="/acme">ACME &amp; CLI</a>.</li>
    <li>Servers die zelf een keten meesturen (nginx, Home Assistant met fullchain) krijgen de nieuwe keten bij de volgende verlenging. ACME doet dat vanzelf; voor andere download je het certificaat opnieuw.</li>
    <li>De CRL van de oude root blijft op zijn adres staan tot hij verloopt<?= $crl ? ' (' . fmt_ts($crl['next'], false) . ", nog {$crl['days']} dagen)" : '' ?>. Daarna kunnen apparaten die alleen de oude root kennen gaan klagen; zorg dat ze dan de nieuwe root hebben.</li>
  </ul>
</div>
<?php endif; ?>

<form method="post" action="/pki/root/replace" class="card" enctype="multipart/form-data"><?= csrf_field() ?>
  <h2><?= $resume ? 'Verder gaan' : 'Nieuwe root' ?></h2>
  <?php if (!$resume): ?>
  <div class="row">
    <div><label>Naam van de nieuwe root <span class="hint">anders dan nu (<?= e($s['root_cn']) ?>)</span></label>
      <input type="text" name="root_cn" value="<?= e($cn) ?>" maxlength="64" pattern="[A-Za-z0-9 .()_\-]{1,64}" required></div>
    <div><label>Sleutel / geldigheid</label><input type="text" value="<?= e($s['root_key']) ?> · <?= (int)$s['root_days'] ?> dagen" disabled></div>
  </div>
  <?php endif; ?>
  <div class="row">
    <div><label><?= $resume ? 'Passphrase van de nieuwe root' : 'Nieuwe root-passphrase' ?> <span class="hint">min. 12 tekens — wordt nergens opgeslagen</span></label><input type="password" name="passphrase" minlength="12" required autocomplete="new-password"></div>
    <div><label>Herhaal passphrase</label><input type="password" name="passphrase2" minlength="12" required autocomplete="new-password"></div>
  </div>
  <p class="small mute">Bewaar de nieuwe passphrase deze keer op een vaste plek, bijvoorbeeld in je wachtwoordmanager, apart van de vault-sleutel.</p>
  <?php if ($stage === 'root' && !$rootOpen): ?><?php vault_key_fields(true); ?><?php endif; ?>
  <?php if (!$resume): ?>
  <label class="check"><input type="checkbox" name="backup" <?= $backupKey !== '' ? 'checked' : 'disabled' ?>> Eerst een volledige vangnet-backup maken<?= $backupKey === '' ? ' <span class="mute">(geen herstelsleutel)</span>' : '' ?></label>
  <label class="check"><input type="checkbox" name="understood" required> Ik begrijp dat de oude root niet meer gebruikt wordt en dat ik de nieuwe root op mijn apparaten moet zetten.</label>
  <?php endif; ?>
  <?php confirm_fields($user); ?>
  <div class="actions"><button class="primary danger"><?= $resume ? 'Verder gaan' : 'Root vervangen' ?></button><a class="btn" href="/pki">Annuleren</a></div>
  <p class="small mute">Dit duurt een paar minuten (met backup langer). Laat de pagina open.</p>
</form>
