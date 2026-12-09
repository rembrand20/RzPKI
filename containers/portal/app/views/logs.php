<?php namespace RzPKI; $title = "Logs $name"; ?>
<h1>Logs: <?= e($name) ?></h1>
<p><a href="/pki">← Terug</a></p>
<pre class="logs"><?= e($logs ?: '(geen output)') ?></pre>
