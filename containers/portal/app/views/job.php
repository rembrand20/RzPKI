<?php namespace RzPKI; $title = 'Bezig…'; ?>
<h1 id="job-title">Bezig…</h1>
<div class="card" id="job" data-job="<?= e($id) ?>" data-next="<?= e($next) ?>">
  <div class="progress"><div class="bar" id="job-bar" style="width:3%"></div></div>
  <p class="small"><span id="job-pct">0%</span> · <span id="job-time">0 s</span></p>
  <ol class="steps" id="job-steps"></ol>
  <div id="job-error" class="flash err" hidden></div>
  <div class="actions"><a class="btn" id="job-back" href="<?= e($next) ?>" hidden>Verder →</a></div>
  <noscript><p>JavaScript staat uit: ververs deze pagina of ga terug naar <a href="/pki">PKI-beheer</a>.</p></noscript>
</div>

