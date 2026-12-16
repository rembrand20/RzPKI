<?php namespace RzPKI; $title = 'SSH-certificaten';
$admin = $user['role'] === 'admin'; $on = Ssh::enabled(); $f = $_SESSION['ssh_form'] ?? []; unset($_SESSION['ssh_form']);
$fqdn = $s['fqdn']; $dom = preg_replace('/^[^.]+\./', '', $fqdn); ?>
<h1>SSH-certificaten</h1>
<p class="mute">Met SSH-certificaten hoef je geen <code>authorized_keys</code> en geen "fingerprint ja/nee"-vragen meer te beheren.
  Servers vertrouwen de <b>user-CA</b>; je krijgt een kort geldig certificaat (standaard <?= (int)$s['ssh_user_hours'] ?> uur) voor je eigen sleutel.
  Clients vertrouwen de <b>host-CA</b>; servers krijgen een hostcertificaat.</p>

<?php if (!$on): ?>
<div class="card">
  <h2>SSH-CA</h2>
  <?php if (!$admin): ?><p>De SSH-CA staat nog niet aan. Vraag een beheerder om hem aan te zetten.</p>
  <?php elseif ($s['ica_installed'] !== '1'): ?><p class="mute">Installeer eerst de intermediate CA (PKI-beheer).</p>
  <?php else: ?>
    <p>Maakt twee SSH-sleutels in de intermediate-container (één voor gebruikers, één voor hosts) en zet SSH aan in step-ca.
      step-ca herstart een paar seconden. De sleutels gaan mee in de backup.</p>
    <form method="post" action="/ssh/enable"><?= csrf_field() ?><div class="actions"><button class="primary">SSH-CA aanzetten</button></div></form>
  <?php endif; ?>
</div>
<?php else: ?>

<?php if ($res): ?>
<div class="card" id="resultaat" style="border-color:var(--ok)">
  <h2>Gemaakt: <?= $res['type'] === 'user' ? 'je gebruikerscertificaat' : 'hostcertificaat voor ' . e($res['principals'][0] ?? '') ?></h2>
  <p class="small">Principals: <b><?= e(implode(', ', $res['principals'])) ?></b> · geldig tot <?= fmt_ts($res['valid_before']) ?> · sleutel <span class="mono"><?= e($res['fp']) ?></span></p>
  <textarea id="ssh-cert" class="mono" rows="5" readonly><?= e($res['cert']) ?></textarea>
  <div class="actions"><button type="button" data-copy="ssh-cert">Kopiëren</button></div>
  <?php if ($res['type'] === 'user'): ?>
    <p class="small">Sla op naast je sleutel, met <code>-cert.pub</code>: bij <code>~/.ssh/id_ed25519</code> hoort <code>~/.ssh/id_ed25519-cert.pub</code>. OpenSSH gebruikt het dan vanzelf.</p>
  <?php else: ?>
    <p class="small">Op de server: sla op als <code>/etc/ssh/ssh_host_ed25519_key-cert.pub</code> (naast de hostsleutel) en zet in <code>sshd_config</code>:
      <code>HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub</code>. Daarna <code>systemctl reload sshd</code>.
      Wil je op deze server ook met je gebruikerscertificaat inloggen, volg dan ook <a href="#vertrouwen">Vertrouwen instellen</a> (op servers).</p>
  <?php endif; ?>
</div>
<?php endif; ?>

<div class="card" id="user">
  <h2>Nieuw gebruikerscertificaat maken</h2>
  <form method="post" action="/ssh/user"><?= csrf_field() ?>
    <label>Publieke sleutel <span class="hint">inhoud van ~/.ssh/id_ed25519.pub (nooit de privésleutel)</span></label>
    <textarea name="public_key" class="mono" rows="3" required placeholder="ssh-ed25519 AAAAC3Nza… jij@laptop"><?= e(($f['type'] ?? '') === 'user' ? $f['public_key'] : '') ?></textarea>
    <div class="row">
      <?php if ($admin): ?><div><label>Principals <span class="hint">Linux-gebruikers waarmee je mag inloggen · leeg = <?= e($user['username']) ?></span></label>
        <input type="text" name="principals" value="<?= e($f['principals'] ?? '') ?>" placeholder="<?= e($user['username']) ?>, root"></div>
      <?php else: ?><div><label>Principal</label><input type="text" value="<?= e($user['username']) ?>" disabled><div class="hint">Je eigen gebruikersnaam. Een beheerder kan andere principals uitgeven.</div></div><?php endif; ?>
      <div><label>Geldigheid <span class="hint">uren · max. <?= (int)$s['ssh_user_max_hours'] ?></span></label>
        <input type="number" name="hours" min="1" max="<?= (int)$s['ssh_user_max_hours'] ?>" value="<?= (int)$s['ssh_user_hours'] ?>"></div>
    </div>
    <div class="actions"><button class="primary">Certificaat maken</button></div>
  </form>
  <p class="small mute">Sneller met de CLI: <code>rzpki ssh login</code> leest je sleutel, haalt het certificaat en zet het op de goede plek.</p>
</div>

<?php if ($admin): ?>
<div class="card" id="host">
  <h2>Nieuw hostcertificaat maken</h2>
  <form method="post" action="/ssh/host"><?= csrf_field() ?>
    <label>Publieke hostsleutel <span class="hint">/etc/ssh/ssh_host_ed25519_key.pub van de server</span></label>
    <textarea name="public_key" class="mono" rows="3" required placeholder="ssh-ed25519 AAAAC3Nza… root@server"><?= e(($f['type'] ?? '') === 'host' ? $f['public_key'] : '') ?></textarea>
    <div class="row">
      <div><label>Hostnamen <span class="hint">waarmee clients verbinden · ook IP-adressen</span></label>
        <input type="text" name="hostnames" required value="<?= e($f['hostnames'] ?? '') ?>" placeholder="server.<?= e($dom) ?>, server, 192.168.2.10"></div>
      <div><label>Geldigheid <span class="hint">dagen · max. <?= (int)$s['ssh_host_max_days'] ?></span></label>
        <input type="number" name="days" min="1" max="<?= (int)$s['ssh_host_max_days'] ?>" value="<?= (int)$s['ssh_host_days'] ?>"></div>
    </div>
    <div class="actions"><button class="primary">Hostcertificaat maken</button></div>
  </form>
  <p class="small mute">Of op de server zelf: <code>sudo rzpki ssh host --install</code> (maakt het certificaat, zet sshd_config en vertrouwt de user-CA).</p>
</div>
<?php endif; ?>

<div class="card" id="instellen">
  <h2 id="vertrouwen">Vertrouwen instellen</h2>
  <h3>Op servers: gebruikerscertificaten accepteren</h3>
  <pre id="ssh-srv">curl -fsSL https://<?= e($fqdn) ?>/ssh/user_ca.pub -o /etc/ssh/rzpki_user_ca.pub
echo 'TrustedUserCAKeys /etc/ssh/rzpki_user_ca.pub' &gt; /etc/ssh/sshd_config.d/50-rzpki.conf
systemctl reload sshd</pre>
  <div class="actions"><button type="button" data-copy="ssh-srv">Kopiëren</button> <a class="btn" href="/ssh/user_ca.pub">user_ca.pub</a></div>
  <p class="small mute">Een certificaat met principal <code>jan</code> mag inloggen als Linux-gebruiker <code>jan</code>. Fingerprint user-CA: <span class="mono"><?= e(Ssh::fingerprint($s['ssh_user_ca'])) ?></span></p>
  <h3>Op clients: hostcertificaten vertrouwen</h3>
  <p class="small">Zet deze regel in <code>~/.ssh/known_hosts</code> (of <code>/etc/ssh/ssh_known_hosts</code> voor iedereen):</p>
  <pre id="ssh-kh"><?= e(Ssh::knownHostsLine(Ssh::hostPattern())) ?></pre>
  <div class="actions"><button type="button" data-copy="ssh-kh">Kopiëren</button> <a class="btn" href="/ssh/host_ca.pub">host_ca.pub</a></div>
  <p class="small mute">Pas het patroon aan als je servers onder andere domeinen of IP-adressen bereikt. Met de CLI: <code>rzpki ssh trust</code>.</p>
</div>

<div class="card">
  <h2><?= $admin ? 'Uitgegeven SSH-certificaten' : 'Mijn SSH-certificaten' ?></h2>
  <?php if (!$list): ?><p class="mute">Nog geen.</p><?php else: ?>
  <div class="tbl"><table><thead><tr><th>Soort</th><th>Principals / hosts</th><th>Sleutel</th><th>Geldig tot</th><th>Door</th></tr></thead><tbody>
  <?php foreach ($list as $c): ?><tr>
    <td><?= $c['type'] === 'user' ? 'Gebruiker' : 'Host' ?></td>
    <td><?= e(implode(', ', $c['principals'])) ?><div class="small mute"><?= e((string)$c['key_id']) ?></div></td>
    <td class="mono small"><?= e((string)$c['fingerprint']) ?></td>
    <td class="small"><?= (int)$c['valid_before'] < time() ? '<span class="pill p-mute">verlopen</span>' : fmt_ts((int)$c['valid_before']) ?></td>
    <td class="small"><?= e((string)$c['requester']) ?> · <?= e((string)$c['source']) ?></td></tr><?php endforeach; ?>
  </tbody></table></div><?php endif; ?>
  <p class="small mute">SSH-certificaten zijn niet in te trekken via een CRL. Houd gebruikerscertificaten daarom kort geldig; bij een gestolen hostsleutel: maak een nieuwe sleutel en een nieuw certificaat.</p>
</div>

<?php if ($admin): ?>
<form class="card" id="instellingen" method="post" action="/ssh/settings"><?= csrf_field() ?>
  <h2>Geldigheid</h2>
  <div class="row">
    <div><label>Gebruiker standaard <span class="hint">uren</span></label><input type="number" name="ssh_user_hours" min="1" value="<?= (int)$s['ssh_user_hours'] ?>"></div>
    <div><label>Gebruiker maximum <span class="hint">uren</span></label><input type="number" name="ssh_user_max_hours" min="1" max="8760" value="<?= (int)$s['ssh_user_max_hours'] ?>"></div>
    <div><label>Host standaard <span class="hint">dagen</span></label><input type="number" name="ssh_host_days" min="1" value="<?= (int)$s['ssh_host_days'] ?>"></div>
    <div><label>Host maximum <span class="hint">dagen</span></label><input type="number" name="ssh_host_max_days" min="1" max="3650" value="<?= (int)$s['ssh_host_max_days'] ?>"></div>
  </div>
  <div class="actions"><button class="primary">Opslaan</button> <span class="small mute">step-ca herstart een paar seconden.</span></div>
</form>
<?php endif; ?>
<?php endif; ?>
