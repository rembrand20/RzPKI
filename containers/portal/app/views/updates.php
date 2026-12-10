<?php namespace RzPKI; $title = 'Updates'; $v = $ops['version'] ?? []; $inst = !empty($ops['installed']); ?>
<h1>Updates</h1>
<?php if (!$inst): ?>
<div class="flash warn">De update- en backuphelper (<span class="mono">rzpki-ops</span>) is nog niet geïnstalleerd op de server. Werk eenmalig bij vanaf de opdrachtregel:
  <pre>cd /opt/rzpki && sudo git pull && sudo ./install.sh --update</pre>Daarna kun je hier bijwerken.</div>
<?php endif; ?>
<?php if (isset($_GET['started'])): ?><div class="flash ok">De update is gestart. Het portal is zo even weg; je ziet dan een onderhoudspagina die vanzelf verder gaat.</div><?php endif; ?>
<?php ops_live($ops, ['update', 'check'], '/updates'); ?>

<div class="card"><h2>Versie</h2>
  <dl>
    <dt>Geïnstalleerd</dt><dd class="mono"><?= e($v['current'] ?? ($ops['agent'] ?? '?')) ?><?= !empty($v['current_tag']) ? '' : ($v ? ' <span class="small mute">(geen release-tag)</span>' : '') ?></dd>
    <dt>Nieuwste release</dt><dd class="mono"><?= e(($v['latest'] ?? '') ?: '—') ?><?php if (!empty($v['available'])): ?> <span class="pill p-warn">update beschikbaar</span><?php elseif (!empty($v['latest'])): ?> <span class="pill p-ok">bijgewerkt</span><?php endif; ?></dd>
    <dt>Laatst gecontroleerd</dt><dd><?= fmt_ts((int)($v['checked'] ?? 0)) ?> <span class="small mute">(automatisch elke 6 uur)</span></dd>
  </dl>
  <?php if ($inst && empty($v['latest']) && !empty($v['checked'])): ?><p class="small mute">Er zijn nog geen releases gepubliceerd (git-tags zoals <span class="mono">v1.0.0</span>). Updates worden alleen als release aangeboden.</p><?php endif; ?>
  <form method="post" action="/updates/check"><?= csrf_field() ?><button <?= $inst ? '' : 'disabled' ?>>Nu controleren</button></form>
</div>

<?php if (!empty($v['available'])): ?>
<div class="card"><h2>Bijwerken naar <?= e($v['latest']) ?></h2>
  <?php if (!empty($v['notes'])): ?><pre><?= e($v['notes']) ?></pre><?php endif; ?>
  <?php if (!empty($v['changes'])): ?><details open><summary class="small">Wijzigingen (<?= count($v['changes']) ?>)</summary><ul class="small">
    <?php foreach ($v['changes'] as $c): ?><li><span class="mono mute"><?= e($c['hash']) ?></span> <?= e($c['subject']) ?></li><?php endforeach; ?></ul></details><?php endif; ?>
  <p class="small">Wat er gebeurt: eerst een vangnet van database en config, dan wordt de nieuwe versie gebouwd en worden de diensten herstart (een paar minuten).
    Daarna controleert de server of portal en CA werken. Lukt dat niet, dan gaat hij automatisch terug naar <?= e($v['current'] ?? 'de vorige versie') ?>, inclusief de database.
    Uitgegeven certificaten blijven geldig; ACME en CRL's zijn alleen tijdens het herstarten even weg.</p>
  <form method="post" action="/updates/run" data-confirm="Nu bijwerken naar <?= e($v['latest']) ?>?"><?= csrf_field() ?>
    <input type="hidden" name="tag" value="<?= e($v['latest']) ?>">
    <?php confirm_fields($user); ?>
    <div class="actions"><button class="primary">Nu bijwerken naar <?= e($v['latest']) ?></button></div></form>
</div>
<?php endif; ?>

<form method="post" action="/updates/settings" class="card"><?= csrf_field() ?><h2>Automatisch bijwerken</h2>
  <label class="check"><input type="checkbox" name="update_auto" <?= $s['update_auto'] === '1' ? 'checked' : '' ?>> Nieuwe releases automatisch installeren</label>
  <div class="row"><div><label>Tijdstip <span class="hint">elke dag, als er een nieuwe release is</span></label><input type="time" name="update_time" value="<?= e($s['update_time']) ?>" required></div><div></div></div>
  <p class="hint">Er wordt dan altijd eerst een vangnet gemaakt, en bij een fout teruggezet. <?= Mailer::configured() ? 'Je krijgt een mail als er een update is geweest of als iets mislukt.' : 'Stel <a href="/settings#mail">SMTP</a> in om een mail te krijgen bij een update of fout.' ?></p>
  <div class="actions"><button class="primary">Opslaan</button></div>
</form>
<?php ops_history($ops, ['update'], '/updates'); ?>
