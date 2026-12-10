<?php namespace RzPKI; $title = 'Kluissleutel'; $short = substr(str_replace('-', '', $fp), 0, 8); ?>
<h1>Kluissleutel bewaren</h1>
<p><a href="/pki#sleutelkluis">← PKI-beheer</a></p>
<div class="card">
  <h2>Stap 1 — sla de kluissleutel op</h2>
  <div class="flash err"><b>Deze sleutel wordt maar één keer getoond.</b> Rz//PKI bewaart alleen het publieke deel. Met dit bestand kan een
    beheerder elke privésleutel in de sleutelkluis openen, ook als de eigenaar zijn wachtwoord kwijt is. Bewaar het net zo zorgvuldig
    als de root-sleutel (wachtwoordkluis + USB-stick), maar als <b>apart bestand</b>.</div>
  <dl class="small"><dt>Algoritme</dt><dd>ML-KEM-1024 (FIPS 203) + X25519, hybride · AES-256-GCM</dd>
    <dt>Vingerafdruk</dt><dd class="mono"><?= e($fp) ?></dd></dl>
  <textarea id="kvkey" class="mono" rows="8" readonly><?= e($key) ?></textarea>
  <div class="actions"><button type="button" class="primary" data-save-text="kvkey" data-file="rzpki-sleutelkluis-<?= e(strtolower($short)) ?>.key">Kluissleutel downloaden (.key)</button>
    <button type="button" data-copy="kvkey">Kopiëren</button></div>
</div>
<div class="card">
  <h2>Stap 2 — controleer de sleutel</h2>
  <p>Kies het bestand dat je net hebt opgeslagen. Pas als het klopt wordt deze kluissleutel actief.<?php if ($replace): ?>
    Tot dan blijft de huidige kluissleutel (<span class="mono"><?= e($s['keyvault_fp']) ?></span>) actief.<?php endif; ?></p>
  <form method="post" action="/pki/keyvault/confirm" enctype="multipart/form-data"><?= csrf_field() ?>
    <?php kv_key_fields('kv_key', 'Nieuwe kluissleutel'); ?>
    <?php if ($replace): ?>
      <div style="margin-top:12px"><?php kv_key_fields('kv_old', 'Huidige (oude) kluissleutel — optioneel'); ?></div>
      <p class="small mute">Met de oude sleutel zet Rz//PKI alle beheerderssloten direct om. Zonder gebeurt dat per sleutel zodra de eigenaar
        hem downloadt; tot dan kan alleen de eigenaar die sleutels openen.</p>
    <?php endif; ?>
    <div class="actions"><button class="primary">Controleren en activeren</button></div>
  </form>
</div>
