<?php namespace RzPKI; $title = "Aanvraag #{$r['id']}"; $own = $r['requester'] === $user['username'] || $user['role'] === 'admin'; ?>
<h1>Aanvraag #<?= (int)$r['id'] ?> <?= status_pill($r['status']) ?></h1>
<div class="card"><dl>
  <dt>Type</dt><dd><?= kind_label($r['kind']) ?></dd>
  <dt>Common Name</dt><dd><?= e($r['cn']) ?></dd>
  <dt>SAN</dt><dd><?= san_list($r['sans']) ?: '—' ?></dd>
  <dt>Aanvrager</dt><dd><?= e($r['requester']) ?> via <?= $r['source'] === 'api' ? 'CLI/API' : 'portal' ?> op <?= fmt_ts((int)$r['created_at']) ?></dd>
  <?php if ($r['note']): ?><dt>Notitie</dt><dd><?= e($r['note']) ?></dd><?php endif; ?>
  <?php if ($r['decided_by']): ?><dt>Beoordeeld</dt><dd><?= e($r['decided_by']) ?> op <?= fmt_ts((int)$r['decided_at']) ?></dd><?php endif; ?>
  <?php if ($r['error']): ?><dt>Melding</dt><dd class="err-c"><?= e($r['error']) ?></dd><?php endif; ?>
  <dt>Sleutel</dt><dd><?= $r['key_file'] ? ($hasKey ? 'door portal gemaakt, staat op de server' : 'verwijderd') : 'eigen CSR — sleutel staat bij de aanvrager' ?></dd>
</dl>
<?php if ($r['status'] === 'pending'): ?>
  <div class="actions">
  <?php if (App::can('approver')): ?>
    <form method="post" action="/pending/<?= (int)$r['id'] ?>/approve"><?= csrf_field() ?><input type="hidden" name="back" value="/requests/<?= (int)$r['id'] ?>"><button class="primary">Goedkeuren</button></form>
    <form method="post" action="/pending/<?= (int)$r['id'] ?>/reject"><?= csrf_field() ?><input type="hidden" name="back" value="/requests/<?= (int)$r['id'] ?>"><button class="danger">Afwijzen</button></form>
  <?php endif; ?>
    <form method="post" action="/requests/<?= (int)$r['id'] ?>/cancel"><?= csrf_field() ?><button>Annuleren</button></form>
  </div>
<?php endif; ?>
</div>

<?php if ($r['status'] === 'issued' && $info): ?>
<div class="card"><h2>Certificaat</h2>
  <dl class="small"><dt>Serial</dt><dd class="mono"><a href="/certs/<?= e($info['serial_hex']) ?>"><?= e($info['serial_hex']) ?></a></dd>
  <dt>Geldig tot</dt><dd><?= fmt_ts($info['not_after']) ?></dd><dt>Gebruik</dt><dd><?= e($info['eku']) ?></dd></dl>
  <div class="actions">
    <a class="btn" href="/requests/<?= (int)$r['id'] ?>/cert">Certificaat (PEM)</a>
    <a class="btn" href="/requests/<?= (int)$r['id'] ?>/fullchain">Fullchain (PEM)</a>
    <?php if ($hasKey && $own): ?><a class="btn" href="/requests/<?= (int)$r['id'] ?>/key">Privésleutel (PEM)</a><?php endif; ?>
  </div>
  <?php if ($hasKey && $own): ?>
  <h3>PFX (Windows / IIS / PowerShell)</h3>
  <form method="post" action="/requests/<?= (int)$r['id'] ?>/pfx" class="row end"><?= csrf_field() ?>
    <div><label>Wachtwoord voor de PFX</label><input type="password" name="password" minlength="8" required autocomplete="new-password"></div>
    <div><button class="primary">PFX downloaden</button></div></form>
  <form method="post" action="/requests/<?= (int)$r['id'] ?>/delete-key" class="actions"><?= csrf_field() ?>
    <button class="sm danger">Privésleutel van server verwijderen</button> <span class="small mute">Doe dit nadat je hem veilig hebt geïnstalleerd.</span></form>
  <?php endif; ?>
  <?php if ($r['kind'] === 'code'): ?>
  <h3>PowerShell-scripts ondertekenen</h3>
<pre>Import-PfxCertificate -FilePath .\codesign.pfx -CertStoreLocation Cert:\CurrentUser\My -Password (Read-Host -AsSecureString)
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object Subject -like "*<?= e($r['cn']) ?>*"
Set-AuthenticodeSignature -FilePath .\script.ps1 -Certificate $cert -TimestampServer http://timestamp.digicert.com
# Clients met AllSigned: root in 'Trusted Root', dit cert in 'Trusted Publishers'</pre>
  <?php endif; ?>
</div>
<?php endif; ?>
