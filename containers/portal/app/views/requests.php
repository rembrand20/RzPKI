<?php namespace RzPKI; $title = 'Aanvragen'; ?>
<h1><?= $all ? 'Alle aanvragen' : 'Mijn aanvragen' ?></h1>
<p><?php if (App::can('approver')): ?><a href="/requests<?= $all ? '' : '?all=1' ?>"><?= $all ? 'Alleen mijn aanvragen' : 'Alle aanvragen tonen' ?></a> · <?php endif; ?><a href="/request">+ Nieuwe aanvraag</a></p>
<div class="card tbl"><table>
<tr><th>#</th><th>Naam</th><th>Type</th><th>SAN</th><?php if ($all): ?><th>Aanvrager</th><?php endif; ?><th>Status</th><th>Datum</th></tr>
<?php foreach ($items as $r): ?>
<tr><td><a href="/requests/<?= (int)$r['id'] ?>">#<?= (int)$r['id'] ?></a></td><td><a href="/requests/<?= (int)$r['id'] ?>"><?= e($r['cn']) ?></a></td>
<td class="small"><?= kind_label($r['kind']) ?><?= $r['source'] === 'api' ? ' · CLI' : '' ?></td><td class="small"><?= san_list($r['sans']) ?></td>
<?php if ($all): ?><td class="small"><?= e($r['requester']) ?></td><?php endif; ?>
<td><?= status_pill($r['status']) ?></td><td class="small"><?= fmt_ts((int)$r['created_at']) ?></td></tr>
<?php endforeach; if (!$items): ?><tr><td colspan="7" class="mute">Nog geen aanvragen</td></tr><?php endif; ?>
</table></div>
