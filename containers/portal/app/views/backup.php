<?php namespace RzPKI; $title = 'Backup'; $inst = !empty($ops['installed']); $hasKey = ($key['fp'] ?? '') !== '';
$t = $target; $remote = $ops['remote'] ?? []; $fmtSize = fn($b) => $b > 1048576 ? round($b / 1048576, 1) . ' MB' : max(1, round($b / 1024)) . ' kB'; ?>
<h1>Backup en herstel</h1>
<?php if (!$inst): ?>
<div class="flash warn">De backuphelper (<span class="mono">rzpki-ops</span>) is nog niet geïnstalleerd. Werk eenmalig bij op de server:
  <pre>cd /opt/rzpki && sudo git pull && sudo ./install.sh --update</pre>Backups terugzetten en de herstelsleutel instellen werken al wel.</div>
<?php endif; ?>
<?php ops_live($ops, ['backup', 'list-remote', 'fetch', 'test-target'], '/backup'); ?>

<div class="card"><h2>Herstelsleutel</h2>
<?php if ($hasKey): ?>
  <p>Backups worden versleuteld met je herstelsleutel <span class="mono"><?= e($key['fp']) ?></span>. De server heeft alleen het publieke deel:
    zonder je <b>herstelcode</b> kan niemand een backup openen, ook jij niet. Bewaar de code op papier of in je wachtwoordmanager, niet op deze server.</p>
<?php else: ?>
  <p>Maak eerst een herstelsleutel. Je krijgt één keer een <b>herstelcode</b> te zien (zoals de noodsleutel van Home Assistant); de server bewaart alleen het publieke deel.
    Daarmee kunnen backups automatisch draaien, terwijl alleen jij ze kunt terugzetten.</p>
<?php endif; ?>
<?php if (($key['pending_fp'] ?? '') !== ''): ?>
  <div class="flash warn">Er is een nieuwe herstelcode gemaakt die nog niet is bevestigd.
    <form method="post" action="/backup/key/discard" style="display:inline"><?= csrf_field() ?><button class="sm">Vergeten</button></form></div>
<?php endif; ?>
  <details<?= $hasKey ? '' : ' open' ?>><summary class="btn sm"><?= $hasKey ? 'Nieuwe herstelcode maken' : 'Herstelsleutel maken' ?></summary>
  <form method="post" action="/backup/key/new"><?= csrf_field() ?>
    <?php if ($hasKey): ?><p class="small">Nieuwe backups gebruiken daarna de nieuwe code. Oude backups blijven alleen met de oude code te openen.</p><?php endif; ?>
    <?php confirm_fields($user); ?>
    <div class="actions"><button class="primary">Herstelcode maken</button></div></form></details>
</div>

<div class="card"><h2>Nu een backup maken</h2>
  <form method="post" action="/backup/now" class="inline-form"><?= csrf_field() ?>
    <select name="type" aria-label="Soort"><option value="full">Volledig (alles, voor een nieuwe server)</option><option value="db">Alleen databases</option></select>
    <button class="primary" <?= $inst && $hasKey ? '' : 'disabled' ?>>Backup maken</button></form>
  <p class="hint"><b>Volledig</b>: beide databases, de volumes van CA en portal (de root alleen versleuteld in zijn vault), config en wachtwoorden.
    <b>Databases</b>: alleen gebruikers, aanvragen, templates, sleutelkluis en de certificaten- en intrekkingenlijst van de CA. De root-vaultsleutel zit er nooit in.</p>
  <form method="post" action="/backup/upload" enctype="multipart/form-data" class="inline-form"><?= csrf_field() ?>
    <label class="small" style="margin:0">Backup uploaden</label><input type="file" name="file" accept=".rzbak" required><button>Uploaden</button></form>
</div>

<div class="card"><h2>Backups op deze server</h2>
<?php if (!$items): ?><p class="mute">Nog geen backups.</p><?php else: ?>
<div class="tbl"><table><tr><th>Bestand</th><th>Gemaakt</th><th>Soort</th><th>Versie</th><th>Grootte</th><th></th></tr>
<?php foreach ($items as $it): $h = $it['header'] ?? []; ?>
<tr><td class="mono small"><?= e($it['name']) ?><?php if (($h['fp'] ?? '') !== '' && $h['fp'] !== ($key['fp'] ?? '')): ?><br><span class="pill p-warn">andere herstelsleutel</span><?php endif; ?></td>
  <td class="small"><?= fmt_ts((int)($h['created'] ?? $it['mtime'])) ?><?= !empty($h['host']) ? '<br><span class="mute">' . e($h['host']) . '</span>' : '' ?></td>
  <td class="small"><?= ($h['type'] ?? '') === 'full' ? 'volledig' : (($h['type'] ?? '') === 'db' ? 'databases' : '?') ?><?= !empty($h['label']) ? ' · ' . e($h['label']) : '' ?></td>
  <td class="small mono"><?= e($h['version'] ?? '') ?></td><td class="small"><?= $fmtSize((int)$it['size']) ?></td>
  <td class="small" style="white-space:nowrap"><?php if (empty($it['error'])): ?><a href="/backup/restore/<?= e($it['name']) ?>">terugzetten</a> ·
    <a href="/backup/download/<?= e($it['name']) ?>">download</a> · <?php else: ?><span class="err-c"><?= e($it['error']) ?></span><?php endif; ?>
    <form method="post" action="/backup/delete" style="display:inline" data-confirm="<?= e($it['name']) ?> verwijderen?"><?= csrf_field() ?><input type="hidden" name="name" value="<?= e($it['name']) ?>"><button class="linkish">verwijderen</button></form></td></tr>
<?php endforeach; ?></table></div>
<?php endif; ?>
  <p class="hint">Map: <span class="mono"><?= e($key['dir'] ?? '') ?></span>. Hier blijven de nieuwste <?= (int)$s['backup_keep_local'] ?> eigen backups staan; uploads ruim je zelf op.</p>
</div>

<form method="post" action="/backup/schedule" class="card" id="planning"><?= csrf_field() ?><h2>Planning</h2>
  <label class="check"><input type="checkbox" name="backup_auto" <?= $s['backup_auto'] === '1' ? 'checked' : '' ?>> Automatisch een backup maken</label>
  <div class="row">
    <div><label>Hoe vaak</label><select name="backup_freq"><option value="daily" <?= $s['backup_freq'] === 'daily' ? 'selected' : '' ?>>elke dag</option><option value="weekly" <?= $s['backup_freq'] === 'weekly' ? 'selected' : '' ?>>elke week</option></select></div>
    <div><label>Dag <span class="hint">bij wekelijks</span></label><select name="backup_weekday"><?php foreach (Ops::WEEKDAYS as $n => $d): ?><option value="<?= $n ?>" <?= (int)$s['backup_weekday'] === $n ? 'selected' : '' ?>><?= $d ?></option><?php endforeach; ?></select></div>
    <div><label>Tijdstip</label><input type="time" name="backup_time" value="<?= e($s['backup_time']) ?>" required></div>
    <div><label>Soort</label><select name="backup_type"><option value="full" <?= $s['backup_type'] === 'full' ? 'selected' : '' ?>>volledig</option><option value="db" <?= $s['backup_type'] === 'db' ? 'selected' : '' ?>>alleen databases</option></select></div>
    <div><label>Bewaren op de doellocatie</label><input type="number" name="backup_keep" min="1" max="365" value="<?= (int)$s['backup_keep'] ?>"></div>
    <div><label>Bewaren op deze server</label><input type="number" name="backup_keep_local" min="1" max="100" value="<?= (int)$s['backup_keep_local'] ?>"></div>
  </div>
  <p class="hint"><?= $hasKey ? '' : 'Stel eerst een herstelsleutel in; zonder sleutel worden er geen backups gemaakt. ' ?><?= Mailer::configured() ? 'Mislukt een backup, dan krijg je een mail.' : 'Stel <a href="/settings#mail">SMTP</a> in om een mail te krijgen als een backup mislukt.' ?></p>
  <div class="actions"><button class="primary">Opslaan</button></div>
</form>

<form method="post" action="/backup/target" class="card" id="locatie" data-target-form><?= csrf_field() ?><h2>Doellocatie</h2>
  <p class="small mute">Elke backup komt eerst op deze server en wordt dan naar de doellocatie gekopieerd, bijvoorbeeld je TrueNAS.</p>
  <label>Waar naartoe</label><select name="type" data-target-type><?php foreach (Ops::TARGETS as $k => $l): ?><option value="<?= $k ?>" <?= $t['type'] === $k ? 'selected' : '' ?>><?= e($l) ?></option><?php endforeach; ?></select>
  <div class="row">
    <div data-for="dir"><label>Map</label><input type="text" name="path" value="<?= e($t['path']) ?>" placeholder="/mnt/backup/rzpki"><div class="hint">Moet schrijfbaar zijn voor gebruiker rzpki; bestaat hij niet, dan wordt hij aangemaakt.</div></div>
    <div data-for="smb nfs sftp"><label>Server</label><input type="text" name="host" value="<?= e($t['host']) ?>" placeholder="truenas.thuis.lan"></div>
    <div data-for="smb"><label>Share</label><input type="text" name="share" value="<?= e($t['share']) ?>" placeholder="backup"></div>
    <div data-for="nfs"><label>Export</label><input type="text" name="share" value="<?= e($t['share']) ?>" placeholder="/mnt/tank/backup" disabled><div class="hint">De uid van rzpki (of mapall) moet er mogen schrijven.</div></div>
    <div data-for="smb sftp"><label>Gebruikersnaam</label><input type="text" name="user" value="<?= e($t['user']) ?>" autocomplete="off"></div>
    <div data-for="smb"><label>Wachtwoord</label><input type="password" name="pass" autocomplete="new-password" placeholder="<?= $t['pass'] !== '' ? '•••••••• (opgeslagen)' : '' ?>"><div class="hint">Leeg = huidige houden. Versleuteld opgeslagen.</div></div>
    <div data-for="smb"><label>Domein <span class="hint">optioneel</span></label><input type="text" name="domain" value="<?= e($t['domain']) ?>"></div>
    <div data-for="smb sftp"><label>Poort <span class="hint">leeg = standaard</span></label><input type="number" name="port" min="0" max="65535" value="<?= $t['port'] ? (int)$t['port'] : '' ?>"></div>
    <div data-for="smb nfs sftp"><label>Submap <span class="hint">optioneel</span></label><input type="text" name="remote_dir" value="<?= e($t['remote_dir']) ?>" placeholder="rzpki"></div>
  </div>
  <div data-for="sftp">
    <?php try { $ssh = App::agent()->call('ops/sshkey', ['renew' => false], 10); } catch (\Throwable $e) { $ssh = ['pub' => '', 'error' => $e->getMessage()]; } ?>
    <label>Publieke SSH-sleutel <span class="hint">zet deze in <span class="mono">~/.ssh/authorized_keys</span> van de gebruiker op de SFTP-server</span></label>
    <?php if ($ssh['pub']): ?><pre><?= e($ssh['pub']) ?></pre><?php else: ?><p class="err-c small"><?= e($ssh['error'] ?? 'nog geen sleutel') ?></p><?php endif; ?>
    <?php if (!empty($ssh['known_hosts'])): ?><p class="hint">Vertrouwde serversleutel (bij de eerste verbinding opgeslagen): <span class="mono"><?= e(substr($ssh['known_hosts'], 0, 120)) ?>…</span></p><?php endif; ?>
  </div>
  <div class="actions"><button class="primary">Opslaan</button> <button name="go" value="test" <?= $inst ? '' : 'disabled' ?>>Opslaan en testen</button></div>
</form>

<?php if ($t['type'] !== 'none'): ?>
<div class="card" id="remote"><h2>Backups op de doellocatie</h2>
  <?php if (!empty($remote['at'])): ?>
    <?php if (!empty($remote['error'])): ?><p class="err-c"><?= e($remote['error']) ?></p><?php endif; ?>
    <?php if (!empty($remote['items'])): ?><div class="tbl"><table><tr><th>Bestand</th><th></th></tr>
      <?php foreach (array_reverse($remote['items']) as $n): $here = (bool)array_filter($items, fn($i) => $i['name'] === $n); ?>
      <tr><td class="mono small"><?= e($n) ?></td><td class="small"><?php if ($here): ?><span class="mute">staat ook op de server</span><?php else: ?>
        <form method="post" action="/backup/fetch" style="display:inline"><?= csrf_field() ?><input type="hidden" name="name" value="<?= e($n) ?>"><button class="sm">Ophalen naar server</button></form><?php endif; ?></td></tr>
      <?php endforeach; ?></table></div><?php elseif (empty($remote['error'])): ?><p class="mute">Geen backups gevonden.</p><?php endif; ?>
    <p class="hint">Bijgewerkt: <?= fmt_ts((int)$remote['at']) ?>. Een opgehaalde backup kun je hierboven terugzetten.</p>
  <?php endif; ?>
  <form method="post" action="/backup/remote"><?= csrf_field() ?><button <?= $inst ? '' : 'disabled' ?>>Lijst ophalen</button></form>
</div>
<?php endif; ?>
<?php ops_history($ops, ['backup', 'fetch', 'test-target', 'list-remote'], '/backup'); ?>
