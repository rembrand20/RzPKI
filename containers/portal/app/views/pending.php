<?php namespace RzPKI; $title = 'Pending'; ?>
<h1>Wachten op goedkeuring</h1>
<?php if ($s['allow_self_approve'] !== '1'): ?><p class="mute small">Vier-ogenprincipe staat aan: je eigen aanvragen kun je niet goedkeuren.</p><?php endif; ?>
<?php foreach ($items as $r): ?>
<div class="card">
  <div class="row end">
    <div><h3><a href="/requests/<?= (int)$r['id'] ?>">#<?= (int)$r['id'] ?> <?= e($r['cn']) ?></a></h3>
      <div class="small"><?= kind_label($r['kind']) ?> · <?= san_list($r['sans']) ?: 'geen SAN' ?></div>
      <div class="small mute">door <?= e($r['requester']) ?> via <?= $r['source'] === 'api' ? 'CLI' : 'portal' ?> · <?= fmt_ts((int)$r['created_at']) ?><?= $r['note'] ? ' · “' . e($r['note']) . '”' : '' ?></div>
      <?php if ($r['error']): ?><div class="small err-c"><?= e($r['error']) ?></div><?php endif; ?>
    </div>
    <div class="actions">
      <form method="post" action="/pending/<?= (int)$r['id'] ?>/approve"><?= csrf_field() ?><button class="primary">Goedkeuren</button></form>
      <form method="post" action="/pending/<?= (int)$r['id'] ?>/reject"><?= csrf_field() ?><input type="text" name="reason" placeholder="reden (optioneel)" class="inline-input"><button class="danger">Afwijzen</button></form>
    </div>
  </div>
</div>
<?php endforeach; if (!$items): ?><div class="card mute">Er staan geen aanvragen klaar. 🎉</div><?php endif; ?>
