<?php namespace RzPKI; $title = 'Herstelcode'; ?>
<h1>Herstelcode</h1>
<?php if ($recovery): ?>
<div class="card">
  <p>Dit is je <b>herstelcode</b>. Je ziet hem <b>één keer</b>. Schrijf hem op of zet hem in je wachtwoordmanager, en bewaar hem <b>niet</b> op deze server.
    Zonder deze code kan niemand je backups terugzetten, ook jij niet.</p>
  <pre class="recovery" style="font-size:18px;letter-spacing:.06em;text-align:center"><?= e($recovery) ?></pre>
  <p class="small mute">Sleutel: <span class="mono"><?= e($fp) ?></span>. De code bevat geen 0, 1, I of O; hoofd- of kleine letters maakt niet uit.</p>
</div>
<?php endif; ?>
<form method="post" action="/backup/key/confirm" class="card" autocomplete="off"><?= csrf_field() ?><h2>Bevestigen</h2>
  <p>Typ de code over om te bevestigen dat je hem goed hebt bewaard. Pas daarna wordt de nieuwe sleutel gebruikt.</p>
  <input type="text" name="code" class="mono" required autocomplete="off" spellcheck="false" placeholder="RZB1-…">
  <div class="actions"><button class="primary">Bevestigen en activeren</button> <a class="btn" href="/backup">Later</a></div>
</form>
