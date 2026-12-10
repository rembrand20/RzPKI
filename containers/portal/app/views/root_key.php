<?php namespace RzPKI; $title = 'Root-sleutel';
$vi = $root['vault'] ?? []; $fp = $vi['pending_fingerprint'] ?? ''; $avail = !empty($root['pending_key_available']);
$open = !empty($root['running']) && !empty($vi['plain']); ?>
<h1>Root-sleutel bewaren</h1>
<p><a href="/pki">← PKI-beheer</a></p>
<?php if (!empty($st['error'])): ?><div class="flash err"><?= e($st['error']) ?></div><?php endif; ?>

<?php if (!$fp): ?>
  <div class="card"><p>Er wacht geen nieuwe root-sleutel op controle.</p>
  <?php if ($open && empty($vi['fingerprint'])): ?>
    <p class="flash err">De root staat open maar heeft nog geen gecontroleerde sleutel.</p>
    <form method="post" action="/pki/root/newkey"><?= csrf_field() ?><button class="primary">Nieuwe sleutel maken</button></form>
  <?php endif; ?></div>
<?php else: ?>
<div class="card">
  <h2>Stap 1 — download de sleutel</h2>
  <div class="flash err"><b>Belangrijk.</b> Dit bestand is de enige manier om de root CA weer aan te zetten. Rz//PKI bewaart het niet.
    Ben je het kwijt, dan is de root onbruikbaar en moet je een nieuwe PKI uitrollen. Bewaar het op <b>minimaal twee plekken</b>,
    bijv. je wachtwoordkluis en een USB-stick of papier in een kluis. Bewaar de root-passphrase apart.</div>
  <dl class="small"><dt>Algoritme</dt><dd>ML-KEM-1024 (FIPS 203) + X25519, hybride · AES-256-GCM</dd>
    <dt>Vingerafdruk</dt><dd class="mono"><?= e($fp) ?></dd></dl>
  <?php if ($avail): ?>
    <div class="actions"><a class="btn primary" href="/pki/root/key/download">Root-sleutel downloaden (.key)</a></div>
  <?php else: ?>
    <p class="flash warn">De sleutel is niet meer beschikbaar (de agent is herstart). Maak een nieuwe; de vorige is nooit actief geworden.</p>
    <form method="post" action="/pki/root/newkey"><?= csrf_field() ?><button class="primary">Nieuwe sleutel maken</button></form>
  <?php endif; ?>
</div>
<div class="card">
  <h2>Stap 2 — controleer de sleutel</h2>
  <p>Kies het bestand dat je net hebt opgeslagen (vanaf de plek waar je het bewaart, niet uit de downloadmap als je het daarna verplaatst).
    Rz//PKI versleutelt de root ermee, ontsleutelt hem ter controle en zet de root daarna uit.<?php if (!empty($vi['fingerprint'])): ?>
    Tot dit gelukt is, blijft de huidige sleutel (<span class="mono"><?= e($vi['fingerprint']) ?></span>) geldig.<?php endif; ?></p>
  <form method="post" action="/pki/root/verify" enctype="multipart/form-data"><?= csrf_field() ?>
    <?php vault_key_fields(); ?>
    <div class="actions"><button class="primary">Controleren, versleutelen en root uitzetten</button></div>
  </form>
</div>
<?php endif; ?>
