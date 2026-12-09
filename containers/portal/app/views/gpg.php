<?php namespace RzPKI; $title = 'RPM-signing'; ?>
<h1>RPM-signing (GPG)</h1>
<p class="mute">RPM-pakketten worden ondertekend met OpenPGP (niet met X.509). Distribueer de publieke sleutel naar je servers en zet <span class="mono">gpgcheck=1</span> in je repo-bestand.</p>
<div class="card"><h2>Sleutels</h2><div class="tbl"><table><tr><th>Naam</th><th>Fingerprint</th><th>Geldig tot</th><th></th></tr>
<?php foreach ($keys as $k): ?><tr><td><?= e(implode(', ', $k['uids'])) ?><div class="small mute">RSA <?= e($k['bits']) ?></div></td><td class="mono small"><?= e($k['fpr']) ?></td>
<td class="small"><?= $k['expires'] ? fmt_ts($k['expires'], false) : 'nooit' ?></td><td><a class="btn sm" href="/gpg/<?= e($k['fpr']) ?>/public">Publieke sleutel</a></td></tr>
<?php endforeach; if (!$keys): ?><tr><td colspan="4" class="mute">Nog geen sleutel</td></tr><?php endif; ?></table></div>
<?php if ($user['role'] === 'admin'): ?>
<details><summary>Nieuwe sleutel maken</summary>
<form method="post" action="/gpg/generate" class="row end"><?= csrf_field() ?>
  <div><label>Naam</label><input type="text" name="name" value="RzPKI RPM Signing" required></div>
  <div><label>E-mail</label><input type="email" name="email" required></div>
  <div><label>Geldig (jaren)</label><input type="number" name="years" value="3" min="1" max="10"></div>
  <div><button class="primary">Aanmaken (RSA 4096)</button></div></form></details>
<?php endif; ?></div>
<?php if ($keys): ?>
<div class="card"><h2>RPM ondertekenen</h2>
<form method="post" action="/gpg/sign" enctype="multipart/form-data" class="row end"><?= csrf_field() ?>
  <div><label>Sleutel</label><select name="fpr"><?php foreach ($keys as $k): ?><option value="<?= e($k['fpr']) ?>"><?= e(($k['uids'][0] ?? '') . ' …' . substr($k['fpr'], -8)) ?></option><?php endforeach; ?></select></div>
  <div><label>.rpm-bestand</label><input type="file" name="rpm" accept=".rpm" required></div>
  <div><button class="primary">Ondertekenen &amp; downloaden</button></div></form>
<pre># Op de clients
curl -o /etc/pki/rpm-gpg/RPM-GPG-KEY-rzpki https://<?= e($s['fqdn']) ?>/gpg/&lt;fingerprint&gt;/public
rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-rzpki
rpm -K pakket.rpm</pre></div>
<?php endif; ?>
