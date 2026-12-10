<?php namespace RzPKI; $title = 'Certificaat aanvragen'; ?>
<h1>Certificaat aanvragen</h1>
<form method="post" action="/request" enctype="multipart/form-data" class="card"><?= csrf_field() ?>
  <label>Type</label>
  <div class="radio">
  <?php foreach (Requests::KINDS as $k => $l): ?>
    <label><input type="radio" name="kind" value="<?= $k ?>" <?= $kind === $k ? 'checked' : '' ?>> <?= e($l) ?></label>
  <?php endforeach; ?>
  </div>

  <div class="tabs">
    <input type="radio" name="mode" value="generate" id="m-gen" checked>
    <label for="m-gen">Sleutel laten maken door portal</label>
    <input type="radio" name="mode" value="csr" id="m-csr">
    <label for="m-csr">Eigen CSR uploaden</label>

    <div class="tab tab-gen">
      <div class="row">
        <div><label>Common Name (CN)</label><input type="text" name="cn" placeholder="nas.thuis.example.nl of 'Rehman Code Signing'"></div>
        <div><label>Sleuteltype</label><select name="key_type">
          <?php foreach (Crypto::KEY_TYPES as $k => $l): ?><option value="<?= $k ?>" <?= $k === 'rsa3072' ? 'selected' : '' ?>><?= $l ?></option><?php endforeach; ?></select></div>
      </div>
      <label>SAN's <span class="hint">DNS-namen, IP-adressen en/of e-mail, gescheiden door komma of spatie. Web: leeg = CN. Code signing: alleen e-mail (optioneel).</span></label>
      <input type="text" name="sans" placeholder="nas.thuis.example.nl, truenas.thuis.example.nl, 192.168.2.10">
      <?php if (empty($user['uk_pub'])): ?>
      <div class="row">
        <div><label>Je accountwachtwoord <span class="hint">eenmalig nodig om je persoonlijke sleutelslot te maken</span></label><input type="password" name="account_password" autocomplete="current-password"></div><div></div>
      </div>
      <?php endif; ?>
      <p class="small mute">De privésleutel gaat direct versleuteld de <b>sleutelkluis</b> in. Jij opent hem met je accountwachtwoord;
        een beheerder alleen met de aparte kluissleutel (die niet op de server staat). Na goedkeuring download je sleutel + certificaat
        zo vaak als nodig, los of samen als PEM, PFX of ZIP. De sleutel wordt gewist bij intrekken en 30 dagen na verlopen.</p>
    </div>
    <div class="tab tab-csr">
      <label>CSR (PEM)</label><textarea name="csr" placeholder="-----BEGIN CERTIFICATE REQUEST-----"></textarea>
      <label>of upload bestand</label><input type="file" name="csr_file" accept=".csr,.req,.pem,.txt">
      <p class="small mute">CN en SAN's worden uit de CSR overgenomen. Windows: <span class="mono">certreq -new</span>, Linux: <span class="mono">openssl req -new</span> of gebruik de <a href="/downloads">rzpki CLI</a>.</p>
    </div>
  </div>
  <label>Notitie <span class="hint">optioneel, voor de goedkeurder</span></label><input type="text" name="note" maxlength="500">
  <div class="actions"><button class="primary">Aanvraag indienen</button></div>
</form>
