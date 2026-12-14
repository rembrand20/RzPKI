<?php namespace RzPKI; $title = 'Root-passphrase opsplitsen'; ?>
<h1>Root-passphrase opsplitsen</h1>
<p class="mute">Shamir's secret sharing: de passphrase wordt verdeeld in delen, waarvan er een aantal nodig is om hem terug te krijgen
  (bijv. 2 van 3). Met minder delen weet je niets over de passphrase. Bij elke root-actie (CRL vernieuwen, intermediate tekenen,
  uitrollen) kun je in plaats van de passphrase de delen plakken. Het portal bewaart de passphrase en de delen nergens.</p>

<?php if ($res): ?>
<div class="card" id="delen">
  <h2><?= (int)$res['k'] ?> van <?= (int)$res['n'] ?> delen · set <?= e($res['set']) ?></h2>
  <div class="flash warn">Deze delen worden maar één keer getoond. Kopieer of print ze nu en verdeel ze. Bewaar nooit <?= (int)$res['k'] ?> delen op dezelfde plek.</div>
  <?php foreach ($res['shares'] as $i => $sh): ?>
  <div class="share">
    <h3>Deel <?= $i + 1 ?> van <?= (int)$res['n'] ?></h3>
    <textarea id="share-<?= $i ?>" class="mono" rows="3" readonly><?= e($sh) ?></textarea>
    <div class="actions"><button type="button" data-copy="share-<?= $i ?>">Kopiëren</button></div>
  </div>
  <?php endforeach; ?>
  <div class="actions"><button type="button" onclick="window.print()">Afdrukken</button>
    <a class="btn" href="/pki/shamir#controleren">Klaar: delen controleren</a></div>
  <p class="small mute">Tip: print elk deel apart (of schrijf het over) en noteer erbij: "Rz//PKI root, set <?= e($res['set']) ?>, <?= (int)$res['k'] ?> van <?= (int)$res['n'] ?> nodig".</p>
</div>
<?php else: ?>
<form class="card" method="post" action="/pki/shamir"><?= csrf_field() ?>
  <h2>Delen maken</h2>
  <div class="row">
    <div><label>Root-passphrase</label><input type="password" name="passphrase" minlength="12" required autocomplete="off"></div>
    <div><label>Nogmaals</label><input type="password" name="passphrase2" minlength="12" required autocomplete="off"></div>
    <div><label>Verdeling</label><select name="scheme">
      <?php foreach (['2/3' => '2 van 3 (aanbevolen)', '2/4' => '2 van 4', '3/4' => '3 van 4', '3/5' => '3 van 5'] as $v => $l): ?><option value="<?= $v ?>"><?= $l ?></option><?php endforeach; ?></select></div>
  </div>
  <p class="small mute">Het portal controleert niet of de passphrase klopt (dat kan alleen de root). Controleer het daarom hieronder, of doe
    meteen een root-actie met de delen, zoals Root-CRL vernieuwen.</p>
  <div class="actions"><button class="primary">Delen maken</button></div>
</form>
<?php endif; ?>

<form class="card" id="controleren" method="post" action="/pki/shamir/check"><?= csrf_field() ?>
  <h2>Delen controleren</h2>
  <label>Delen <span class="hint">één per regel</span></label>
  <textarea name="passphrase_shares" class="mono" rows="4" required placeholder="RZPKI-SSS1-…"></textarea>
  <label>Passphrase <span class="hint">optioneel: om te zien of de delen dezelfde passphrase opleveren</span></label>
  <input type="password" name="passphrase" autocomplete="off">
  <div class="actions"><button class="primary">Controleren</button> <a class="btn" href="/pki">Terug naar PKI</a></div>
</form>
