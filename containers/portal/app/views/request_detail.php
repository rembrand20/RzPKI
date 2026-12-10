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
  <dt>Sleutel</dt><dd><?php if ($hasKey && !empty($keyState['legacy'])): ?>door portal gemaakt — versleuteld met het downloadwachtwoord (oude aanvraag); gaat bij de volgende download de sleutelkluis in
    <?php elseif ($hasKey): ?><span class="pill p-ok">in de sleutelkluis</span> versleuteld · eigenaar <?= $keyState['owner_ok'] ? '✓' : '<span class="err-c">niet gekoppeld</span>' ?>
      · beheerdersslot <?= $keyState['vault'] ? '✓' : '<span class="mute">nog niet</span>' ?>
      <?php if (!empty($r['key_downloaded_at'])): ?><span class="small mute">· laatst gedownload <?= fmt_ts((int)$r['key_downloaded_at']) ?></span><?php endif; ?>
    <?php elseif ($r['source'] === 'portal' && $r['csr'] && !$r['key_file']): ?>niet (meer) op de server<?php if (!empty($r['key_downloaded_at'])): ?> <span class="small mute">(gedownload op <?= fmt_ts((int)$r['key_downloaded_at']) ?>)</span><?php endif; ?>
    <?php else: ?>eigen CSR — sleutel staat bij de aanvrager<?php endif; ?></dd>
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
  <h3>Downloaden</h3>
  <form method="post" action="/requests/<?= (int)$r['id'] ?>/download" enctype="multipart/form-data"><?= csrf_field() ?>
    <?php download_panel('request', Bundle::safeName($r['cn']), $keyMode, $r['cn'] . ' · geldig tot ' . fmt_ts($info['not_after'], false)); ?>
    <div class="actions"><button class="primary" data-dl-go>Downloaden</button></div>
  </form>
  <?php if ($hasKey && $own): ?>
  <form method="post" action="/requests/<?= (int)$r['id'] ?>/delete-key" class="actions" data-confirm="Privésleutel uit de sleutelkluis wissen? Daarna is hij niet meer te downloaden."><?= csrf_field() ?>
    <button class="sm danger">Sleutel uit de kluis wissen</button> <span class="small mute">Bijv. als de sleutel alleen nog op de server zelf hoort te staan.
    Bij intrekken en 30 dagen na verlopen gebeurt dit automatisch.</span></form>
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
