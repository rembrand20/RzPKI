<?php namespace RzPKI; $title = 'Downloads'; ?>
<h1>rzpki CLI downloaden</h1>
<div class="card tbl"><table><tr><th>Bestand</th><th>Grootte</th><th>SHA-256</th></tr>
<?php foreach ($files as $f): ?><tr><td><a href="/downloads/<?= e($f['name']) ?>"><?= e($f['name']) ?></a></td><td class="small"><?= round($f['size'] / 1048576, 1) ?> MB</td><td class="mono small"><?= e($f['sha256']) ?></td></tr>
<?php endforeach; if (!$files): ?><tr><td colspan="3" class="mute">Geen bestanden; draai op de host <span class="mono">install.sh</span> opnieuw om de CLI te bouwen.</td></tr><?php endif; ?>
</table></div>
<p><a href="/acme">Gebruiksvoorbeelden →</a></p>
