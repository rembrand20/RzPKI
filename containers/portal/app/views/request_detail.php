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
  <dt>Sleutel</dt><dd><?php if ($hasKey): ?>door portal gemaakt — staat versleuteld op de server tot de eenmalige download
    <?php elseif (!empty($r['key_downloaded_at'])): ?><span class="pill p-ok">gedownload</span> op <?= fmt_ts((int)$r['key_downloaded_at']) ?> en van de server gewist
    <?php elseif ($r['source'] === 'portal' && $r['csr'] && !$r['key_file']): ?>niet (meer) op de server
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
  <div class="actions">
    <a class="btn" href="/requests/<?= (int)$r['id'] ?>/cert">Certificaat (PEM)</a>
    <a class="btn" href="/requests/<?= (int)$r['id'] ?>/fullchain">Fullchain (PEM)</a>
  </div>
  <?php if (!empty($r['key_downloaded_at'])): ?>
  <div class="flash warn">De privésleutel is op <?= fmt_ts((int)$r['key_downloaded_at']) ?> gedownload en daarna van de server gewist.
    Hij is <b>niet opnieuw te downloaden</b>. Controleer dat je het bestand veilig hebt opgeslagen. Kwijt? Trek dit certificaat in en vraag een nieuw aan.</div>
  <?php endif; ?>
  <?php if ($hasKey && $own): ?>
  <h3>Sleutel + certificaat downloaden (eenmalig)</h3>
  <div class="flash err"><b>Let op: dit kan maar één keer.</b> Direct na het downloaden wordt de privésleutel van de server gewist.
    Sla het bestand meteen op een veilige plek op (bijv. je wachtwoordkluis of de doelserver).</div>
  <form method="post" action="/requests/<?= (int)$r['id'] ?>/download" data-reload-after-submit><?= csrf_field() ?>
    <div class="row">
      <div><label>Formaat</label><div class="radio">
        <label><input type="radio" name="format" value="pfx" checked> PFX / PKCS#12 <span class="hint">Windows, IIS, PowerShell (Server 2019+)</span></label>
        <label><input type="radio" name="format" value="pem"> ZIP met PEM-bestanden <span class="hint">Linux, nginx, Home Assistant</span></label>
      </div></div>
      <div><label>Downloadwachtwoord <span class="hint">gekozen bij de aanvraag; ook het PFX-wachtwoord</span></label>
        <input type="password" name="key_password" required autocomplete="off"></div>
    </div>
    <label class="check"><input type="checkbox" name="chain" checked> Chain toevoegen (intermediate + root CA)</label>
    <label class="check"><input type="checkbox" name="confirm_once" required> Ik begrijp dat de privésleutel hierna niet opnieuw te downloaden is</label>
    <div class="actions"><button class="primary">Eenmalig downloaden</button></div>
  </form>
  <form method="post" action="/requests/<?= (int)$r['id'] ?>/delete-key" class="actions"><?= csrf_field() ?>
    <button class="sm danger">Sleutel wissen zonder downloaden</button> <span class="small mute">Bijv. als je het wachtwoord kwijt bent.</span></form>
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
