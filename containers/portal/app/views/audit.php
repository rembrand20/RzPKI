<?php namespace RzPKI; $title = 'Audit-log'; ?>
<h1>Audit-log</h1>
<div class="card tbl"><table><tr><th>Tijd</th><th>Gebruiker</th><th>Actie</th><th>Details</th><th>IP</th></tr>
<?php foreach ($rows as $r): ?><tr><td class="small"><?= fmt_ts((int)$r['ts']) ?></td><td><?= e($r['username']) ?></td><td class="mono small"><?= e($r['action']) ?></td><td class="small"><?= e($r['detail']) ?></td><td class="small mute"><?= e($r['ip']) ?></td></tr>
<?php endforeach; ?></table></div>
