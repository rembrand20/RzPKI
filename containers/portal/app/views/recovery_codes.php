<?php namespace RzPKI; $title = 'Herstelcodes'; ?>
<h1>Je herstelcodes</h1>
<div class="card narrow-wide">
  <div class="flash warn"><b>Bewaar deze codes nu.</b> Ze worden maar één keer getoond. Met een herstelcode kom je binnen
    als je je telefoon of passkey kwijt bent. Elke code werkt één keer.</div>
  <ol class="codes" id="codes"><?php foreach ($codes as $c): ?><li><?= e($c) ?></li><?php endforeach; ?></ol>
  <div class="actions">
    <button type="button" data-copy="codes">Kopiëren</button>
    <button type="button" data-save-codes="codes" data-file="rzpki-herstelcodes-<?= e($user['username']) ?>.txt">Downloaden (.txt)</button>
    <button type="button" data-print>Afdrukken</button>
  </div>
  <p class="small mute">Tip: zet ze in je wachtwoordmanager, of print ze en bewaar ze bij je root-sleutel.</p>
  <div class="actions"><a class="btn primary" href="/">Ik heb ze bewaard, verder</a></div>
</div>
