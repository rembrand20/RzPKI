<?php namespace RzPKI; $title = 'PKI-beheer';
$c = $st['containers'] ?? []; $root = $st['root'] ?? [];
$rootOk = $s['root_installed'] === '1'; $icaOk = $s['ica_installed'] === '1'; ?>
<h1>PKI-beheer</h1>
<?php if (!empty($st['error'])): ?><div class="flash err"><?= e($st['error']) ?></div><?php endif; ?>

<div class="grid">
<?php foreach (['rzpki-portal' => 'Portal', 'rzpki-db' => 'MariaDB', 'rzpki-root' => 'Root CA', 'rzpki-ca' => 'Intermediate CA'] as $n => $l): ?>
  <div class="card"><div class="small mute"><?= $l ?></div><div><?= status_pill($c[$n] ?? 'absent') ?></div>
  <?php if (($c[$n] ?? 'absent') !== 'absent'): ?><a class="small" href="/pki/logs/<?= $n ?>">logs</a><?php endif; ?></div>
<?php endforeach; ?>
</div>

<div class="card">
  <h2>1. Root CA (offline)</h2>
  <?php if (!$rootOk): ?>
    <p>Maakt de root-container aan (zonder netwerk) en genereert de root-sleutel, versleuteld met jouw passphrase. Daarna krijg je
      een <b>post-quantum root-sleutel</b> (ML-KEM-1024 + X25519) om te bewaren: als de root uit staat, is hij daarmee versleuteld
      en kun je hem alleen met dat bestand weer aanzetten.</p>
    <dl class="small"><dt>Naam</dt><dd><?= e("CN={$s['root_cn']}, O={$s['org']}, C={$s['country']}") ?></dd>
      <dt>Sleutel / geldigheid</dt><dd><?= e($s['root_key']) ?> · <?= (int)$s['root_days'] ?> dagen</dd>
      <dt>Publicatie</dt><dd>http://<?= e($s['fqdn']) ?>/ca/root.crt · /crl/<?= e(Pki::crlName()) ?></dd></dl>
    <?php if ($s['fqdn'] === App::DEFAULTS['fqdn']): ?>
    <div class="flash warn">De FQDN staat nog op het voorbeeld <b><?= e($s['fqdn']) ?></b>. Vul eerst de <a href="/settings">instellingen</a> in en sla ze op.</div>
    <?php else: ?>
    <form method="post" action="/pki/root/install"><?= csrf_field() ?>
      <div class="row">
        <div><label>Root-passphrase <span class="hint">min. 12 tekens — wordt nergens opgeslagen</span></label><input type="password" name="passphrase" minlength="12" required autocomplete="new-password"></div>
        <div><label>Herhaal passphrase</label><input type="password" name="passphrase2" minlength="12" required autocomplete="new-password"></div>
      </div>
      <label class="check"><input type="checkbox" name="confirm_settings" required> De <a href="/settings">instellingen</a> kloppen; naam, domein en sleuteltype liggen hierna vast.</label>
      <div class="actions"><button class="primary">Root CA installeren</button></div>
    </form>
    <?php endif; ?>
  <?php else: ?>
    <?php $vi = $root['vault'] ?? []; $running = !empty($root['running']); $open = $running && !empty($vi['plain']);
      $needsVerify = !empty($vi['pending']) || ($open && empty($vi['fingerprint'])); ?>
    <dl class="small">
      <dt>Status</dt><dd><?= $open ? status_pill('running') . ' <span class="small mute">ontsleuteld in het geheugen</span>' : ($running ? status_pill('running') . ' <span class="small mute">vergrendeld</span>' : status_pill('stopped') . ' <span class="small mute">versleuteld</span>') ?></dd>
      <dt>Subject</dt><dd><?= e($root['subject'] ?? '') ?></dd>
      <dt>Geldig tot</dt><dd><?= e($root['not_after'] ?? '') ?></dd>
      <dt>SHA-256</dt><dd class="mono"><?= e($root['sha256'] ?? '') ?></dd>
      <dt>Versleuteling</dt><dd><?php if (!empty($vi['fingerprint'])): ?>ML-KEM-1024 + X25519 · sleutel <span class="mono"><?= e($vi['fingerprint']) ?></span><?php if (!empty($vi['sealed_at'])): ?> · laatst versleuteld <?= fmt_ts((int)$vi['sealed_at']) ?><?php endif; ?>
        <?php elseif (!empty($vi['legacy'])): ?><span class="pill p-err">niet versleuteld</span> (oudere installatie)<?php else: ?><span class="pill p-warn">nog geen gecontroleerde sleutel</span><?php endif; ?></dd>
      <dt>Root-CRL</dt><dd><?= $crl ? 'geldig tot ' . fmt_ts($crl['next']) . " ({$crl['days']} dagen)" : 'geen' ?></dd>
    </dl>

    <?php if ($needsVerify): ?>
      <div class="flash warn"><b>Actie nodig:</b> download de root-sleutel en controleer hem. Tot dan blijft de root aan (alleen in het geheugen).
        <a class="btn sm primary" href="/pki/root/key">Naar root-sleutel →</a></div>
    <?php elseif (!empty($vi['legacy']) && empty($vi['vault'])): ?>
      <div class="flash err"><b>Deze root is nog niet versleuteld.</b> Zet hem om naar de versleutelde opslag: de root wordt ingelezen in het geheugen en je krijgt een nieuwe post-quantum sleutel om te bewaren.</div>
      <form method="post" action="/pki/root/start"><?= csrf_field() ?><button class="primary">Root versleutelen</button></form>
    <?php elseif ($open): ?>
      <p class="flash warn">De root staat aan en is ontsleuteld in het geheugen. Zet hem uit zodra je klaar bent.</p>
      <div class="actions">
        <form method="post" action="/pki/root/stop"><?= csrf_field() ?><button class="danger">Root uitzetten (versleutelen)</button></form>
        <form method="post" action="/pki/root/newkey" data-confirm="Een nieuwe root-sleutel maken? Je moet hem daarna downloaden en controleren; tot dan blijft de huidige sleutel geldig."><?= csrf_field() ?><button>Sleutel vervangen</button></form>
      </div>
    <?php else: ?>
      <form method="post" action="/pki/root/start" enctype="multipart/form-data" class="card inner"><?= csrf_field() ?>
        <h3>Root aanzetten</h3>
        <?php vault_key_fields(true); ?>
        <div class="actions"><button class="primary">Root aanzetten (ontsleutelen)</button>
          <?php if ($running): ?><span class="small mute">De container draait al maar is nog vergrendeld.</span><?php endif; ?></div>
      </form>
    <?php endif; ?>
    <div class="actions"><a class="btn" href="/ca/root.crt">root.crt downloaden</a></div>
    <?php if ($s['root_replace'] !== ''): ?>
      <div class="flash err"><b>Het vervangen van de root is niet afgemaakt.</b> <a class="btn sm primary" href="/pki/root/replace">Verder gaan →</a></div>
    <?php elseif ($s['root_prev_pem'] !== ''): $prev = Crypto::certInfo($s['root_prev_pem']); ?>
      <div class="flash warn"><b>Overgang naar de nieuwe root</b> (sinds <?= fmt_ts((int)$s['root_replaced_at']) ?>).
        Zet de nieuwe root op al je apparaten. Uitgegeven certificaten blijven geldig onder beide roots.
        <dl class="small"><dt>Vorige root</dt><dd><?= e($prev['subject'] ?? '') ?> · <span class="mono"><?= e(substr($prev['sha256'] ?? '', 0, 23)) ?>…</span> · <a href="/ca/root-vorige.crt">download</a></dd>
          <dt>CRL vorige root</dt><dd><?= $prevCrl ? 'geldig tot ' . fmt_ts($prevCrl['next'], false) . " (nog {$prevCrl['days']} dagen; kan niet meer vernieuwd worden)" : 'onbekend' ?></dd></dl>
        <form method="post" action="/pki/root/transition/finish" data-confirm="Staat de nieuwe root op al je apparaten? Het portal stuurt daarna alleen nog de nieuwe keten mee."><?= csrf_field() ?>
          <button class="sm">Overgang afronden</button> <span class="small mute">Het portal stuurt nu ook het vorige intermediate-certificaat mee, zodat apparaten met alleen de oude root het nog vertrouwen.</span></form></div>
    <?php endif; ?>
    <?php if (!$needsVerify && !empty($vi['vault'])): ?>
    <details><summary>Root-CRL vernieuwen</summary>
      <form method="post" action="/pki/root/crl" enctype="multipart/form-data"><?= csrf_field() ?>
        <div class="row end"><div><label>Root-passphrase</label><input type="password" name="passphrase" minlength="12" required></div></div>
        <?php if (!$open): ?><?php vault_key_fields(true); ?><?php endif; ?>
        <div class="actions"><button>CRL vernieuwen</button></div></form>
      <p class="small mute"><?= $open ? 'De root staat aan.' : 'De root wordt hiervoor kort geopend en daarna weer versleuteld en uitgezet.' ?></p>
    </details>
    <?php endif; ?>
    <?php if ($icaOk && $s['root_replace'] === '' && $s['root_prev_pem'] === '' && !$needsVerify): ?>
    <details><summary>Passphrase kwijt? Root vervangen</summary>
      <p class="small">Zonder passphrase kan de root niet meer gebruikt worden: geen root-CRL vernieuwen en geen intermediate tekenen.
        Je kunt dan een nieuwe root maken die de bestaande intermediate-sleutel opnieuw tekent. Uitgegeven certificaten blijven geldig;
        de nieuwe root moet wel op je apparaten.</p>
      <a class="btn" href="/pki/root/replace">Root vervangen…</a>
    </details>
    <?php endif; ?>
  <?php endif; ?>
</div>

<div class="card">
  <h2>2. Intermediate CA (step-ca + ACME)</h2>
  <?php if (!$rootOk): ?><p class="mute">Installeer eerst de root CA.</p>
  <?php elseif (!$icaOk): ?>
    <p>Dit doet in één keer: sleutel + CSR maken in de CA-container → root kort aanzetten en de CSR tekenen → root weer uit → step-ca met MariaDB, ACME en de provisioners voor web, client en code signing starten → het portal krijgt een eigen certificaat.</p>
    <dl class="small"><dt>Naam</dt><dd><?= e($s['ica_cn']) ?> · <?= e($s['ica_key']) ?> · <?= (int)$s['ica_days'] ?> dagen</dd>
      <dt>Certificaten</dt><dd>ACME <?= (int)$s['acme_days'] ?>d · web <?= (int)$s['web_days'] ?>d · client <?= (int)$s['client_days'] ?>d · code <?= (int)$s['code_days'] ?>d</dd>
      <dt>Name constraints</dt><dd><?= e($s['name_constraints'] ?: 'geen') ?></dd></dl>
    <?php $rootOpen = !empty($root['running']) && !empty($root['vault']['plain']); ?>
    <form method="post" action="/pki/ca/install" enctype="multipart/form-data"><?= csrf_field() ?>
      <div class="row end"><div><label>Root-passphrase</label><input type="password" name="passphrase" minlength="12" required></div></div>
      <?php if (!$rootOpen): ?><?php vault_key_fields(true); ?><?php endif; ?>
      <div class="actions"><button class="primary">Intermediate installeren</button></div>
      <p class="small mute">Dit duurt ongeveer een minuut. Na afloop herlaadt het portal met een nieuw certificaat; je browser vertrouwt dat zodra je root.crt hebt geïnstalleerd.</p>
    </form>
  <?php else: ?>
    <?php $ica = Crypto::certInfo($s['ica_pem']); $running = ($c['rzpki-ca'] ?? '') === 'running'; ?>
    <dl class="small"><dt>Status</dt><dd><?= status_pill($c['rzpki-ca'] ?? 'absent') ?></dd>
      <dt>Subject</dt><dd><?= e($ica['subject']) ?></dd><dt>Geldig tot</dt><dd><?= fmt_ts($ica['not_after']) ?></dd>
      <dt>ACME-directory</dt><dd class="mono">https://<?= e($s['fqdn']) ?>:9000/acme/acme/directory</dd>
      <?php $pc = @file_get_contents(App::$data . '/tls/portal.crt'); $pi = $pc ? @openssl_x509_parse($pc) : false; if ($pi): ?>
      <dt>Portal-certificaat</dt><dd><span class="mono"><?= e(str_replace(['DNS:', 'IP Address:'], '', $pi['extensions']['subjectAltName'] ?? '')) ?></span>
        · geldig tot <?= fmt_ts((int)$pi['validTo_time_t'], false) ?> · <a href="/settings">namen wijzigen</a></dd>
      <?php endif; ?></dl>
    <div class="actions">
      <?php foreach ($running ? ['restart' => 'Herstarten', 'stop' => 'Stoppen'] : ['start' => 'Starten'] as $a => $l): ?>
        <form method="post" action="/pki/control/ca/<?= $a ?>"><?= csrf_field() ?><button class="<?= $a === 'stop' ? 'danger' : '' ?>"><?= $l ?></button></form>
      <?php endforeach; ?>
      <form method="post" action="/pki/portal-cert"><?= csrf_field() ?><button>Portal-certificaat vernieuwen</button></form>
      <a class="btn" href="/ca/chain.pem">chain.pem</a>
    </div>
  <?php endif; ?>
</div>

<div class="card" id="sleutelkluis">
  <h2>3. Sleutelkluis (privésleutels van certificaten)</h2>
  <p class="small mute">Privésleutels die het portal maakt staan versleuteld in de kluis, elk met een eigen sleutel. De eigenaar opent ze met zijn
    accountwachtwoord; een beheerder alleen met de aparte kluissleutel (ML-KEM-1024 + X25519), die net als de root-sleutel niet op de server staat.
    Sleutels worden gewist bij intrekken en 30 dagen na verlopen.</p>
  <dl class="small">
    <dt>Kluissleutel</dt><dd><?php if ($s['keyvault_fp'] !== ''): ?><span class="pill p-ok">actief</span> <span class="mono"><?= e($s['keyvault_fp']) ?></span>
      <?php else: ?><span class="pill p-warn">niet ingesteld</span> — zonder kluissleutel kan niemand bij een sleutel als de eigenaar zijn wachtwoord kwijt is<?php endif; ?></dd>
    <dt>Sleutels</dt><dd><?= (int)$kv['total'] ?> in de kluis · <?= (int)$kv['vault'] ?> met beheerdersslot
      <?php if ($kv['legacy']): ?> · <?= (int)$kv['legacy'] ?> oud (downloadwachtwoord, gaat bij de volgende download over)<?php endif; ?></dd>
  </dl>
  <?php if ($s['keyvault_fp'] !== '' && $kv['total'] - $kv['legacy'] > $kv['vault']): ?>
    <p class="small mute"><?= (int)($kv['total'] - $kv['legacy'] - $kv['vault']) ?> sleutel(s) hebben nog geen (actueel) beheerdersslot; dat komt er bij de volgende download door de eigenaar.</p>
  <?php endif; ?>
  <div class="actions">
    <form method="post" action="/pki/keyvault/new"<?= $s['keyvault_fp'] !== '' ? ' data-confirm="Nieuwe kluissleutel maken? De huidige blijft actief tot je de nieuwe hebt gecontroleerd."' : '' ?>><?= csrf_field() ?>
      <button class="<?= $s['keyvault_fp'] === '' ? 'primary' : '' ?>"><?= $s['keyvault_fp'] === '' ? 'Kluissleutel maken' : 'Nieuwe kluissleutel maken' ?></button></form>
  </div>
  <?php if ($kv['unlinked']): ?>
  <h3>Opnieuw koppelen</h3>
  <p class="small">Na een wachtwoordreset door een beheerder kan de gebruiker zijn bestaande sleutels niet meer openen. Koppel ze opnieuw met de kluissleutel.</p>
  <form method="post" action="/pki/keyvault/relink" enctype="multipart/form-data"><?= csrf_field() ?>
    <div class="row end"><div><label>Gebruiker</label><select name="user">
      <?php foreach ($kv['unlinked'] as $un => $cnt): ?><option value="<?= e($un) ?>"><?= e($un) ?> (<?= (int)$cnt ?>)</option><?php endforeach; ?></select></div><div></div></div>
    <?php kv_key_fields(); ?>
    <div class="actions"><button class="primary">Opnieuw koppelen</button></div>
  </form>
  <?php endif; ?>
</div>
