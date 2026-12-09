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
    <p>Maakt de root-container aan (zonder netwerk), genereert de root-sleutel versleuteld met jouw passphrase en zet de container daarna weer uit.</p>
    <dl class="small"><dt>Naam</dt><dd><?= e("CN={$s['root_cn']}, O={$s['org']}, C={$s['country']}") ?></dd>
      <dt>Sleutel / geldigheid</dt><dd><?= e($s['root_key']) ?> · <?= (int)$s['root_days'] ?> dagen</dd>
      <dt>Publicatie</dt><dd>http://<?= e($s['fqdn']) ?>/ca/root.crt · /crl/root.crl</dd></dl>
    <form method="post" action="/pki/root/install"><?= csrf_field() ?>
      <div class="row">
        <div><label>Root-passphrase <span class="hint">min. 12 tekens — wordt nergens opgeslagen</span></label><input type="password" name="passphrase" minlength="12" required autocomplete="new-password"></div>
        <div><label>Herhaal passphrase</label><input type="password" name="passphrase2" minlength="12" required autocomplete="new-password"></div>
      </div>
      <label class="check"><input type="checkbox" name="confirm_settings" required> De <a href="/settings">instellingen</a> kloppen; naam, domein en sleuteltype liggen hierna vast.</label>
      <div class="actions"><button class="primary">Root CA installeren</button></div>
    </form>
  <?php else: ?>
    <dl class="small">
      <dt>Status</dt><dd><?= status_pill($c['rzpki-root'] ?? 'absent') ?></dd>
      <dt>Subject</dt><dd><?= e($root['subject'] ?? '') ?></dd>
      <dt>Geldig tot</dt><dd><?= e($root['not_after'] ?? '') ?></dd>
      <dt>SHA-256</dt><dd class="mono"><?= e($root['sha256'] ?? '') ?></dd>
      <dt>Root-CRL</dt><dd><?= $crl ? 'geldig tot ' . fmt_ts($crl['next']) . " ({$crl['days']} dagen)" : 'geen' ?></dd>
    </dl>
    <div class="actions">
      <a class="btn" href="/ca/root.crt">root.crt downloaden</a>
      <?php $running = ($c['rzpki-root'] ?? '') === 'running'; ?>
      <form method="post" action="/pki/control/root/<?= $running ? 'stop' : 'start' ?>"><?= csrf_field() ?>
        <button class="<?= $running ? 'danger' : '' ?>"><?= $running ? 'Root uitzetten' : 'Root aanzetten' ?></button></form>
    </div>
    <?php if ($running): ?><p class="flash warn">De root draait. Zet hem uit zodra je klaar bent.</p><?php endif; ?>
    <details><summary>Root-CRL vernieuwen</summary>
      <form method="post" action="/pki/root/crl" class="row end"><?= csrf_field() ?>
        <div><label>Root-passphrase</label><input type="password" name="passphrase" minlength="12" required></div>
        <div><button>CRL vernieuwen</button></div></form>
      <p class="small mute">De root wordt hiervoor kort gestart en daarna weer in de oude staat gezet.</p>
    </details>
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
    <form method="post" action="/pki/ca/install"><?= csrf_field() ?>
      <div class="row end"><div><label>Root-passphrase</label><input type="password" name="passphrase" minlength="12" required></div>
      <div><button class="primary">Intermediate installeren</button></div></div>
      <p class="small mute">Dit duurt ongeveer een minuut. Na afloop herlaadt het portal met een nieuw certificaat; je browser vertrouwt dat zodra je root.crt hebt geïnstalleerd.</p>
    </form>
  <?php else: ?>
    <?php $ica = Crypto::certInfo($s['ica_pem']); $running = ($c['rzpki-ca'] ?? '') === 'running'; ?>
    <dl class="small"><dt>Status</dt><dd><?= status_pill($c['rzpki-ca'] ?? 'absent') ?></dd>
      <dt>Subject</dt><dd><?= e($ica['subject']) ?></dd><dt>Geldig tot</dt><dd><?= fmt_ts($ica['not_after']) ?></dd>
      <dt>ACME-directory</dt><dd class="mono">https://<?= e($s['fqdn']) ?>:9000/acme/acme/directory</dd></dl>
    <div class="actions">
      <?php foreach ($running ? ['restart' => 'Herstarten', 'stop' => 'Stoppen'] : ['start' => 'Starten'] as $a => $l): ?>
        <form method="post" action="/pki/control/ca/<?= $a ?>"><?= csrf_field() ?><button class="<?= $a === 'stop' ? 'danger' : '' ?>"><?= $l ?></button></form>
      <?php endforeach; ?>
      <form method="post" action="/pki/portal-cert"><?= csrf_field() ?><button>Portal-certificaat vernieuwen</button></form>
      <a class="btn" href="/ca/chain.pem">chain.pem</a>
    </div>
  <?php endif; ?>
</div>
