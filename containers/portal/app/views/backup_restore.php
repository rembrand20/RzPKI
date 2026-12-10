<?php namespace RzPKI; $title = 'Backup terugzetten'; $h = $it['header'] ?? []; $full = ($h['type'] ?? '') === 'full'; ?>
<h1>Backup terugzetten</h1>
<div class="card"><dl>
  <dt>Bestand</dt><dd class="mono"><?= e($it['name']) ?></dd>
  <dt>Gemaakt</dt><dd><?= fmt_ts((int)($h['created'] ?? 0)) ?> op <?= e($h['host'] ?? '?') ?> (versie <span class="mono"><?= e($h['version'] ?? '?') ?></span>)</dd>
  <dt>Inhoud</dt><dd><?= $full ? 'volledig: databases, volumes, config' : 'alleen databases' ?></dd>
  <dt>Herstelsleutel</dt><dd class="mono"><?= e($h['fp'] ?? '') ?></dd>
</dl></div>
<form method="post" action="/backup/restore/<?= e($it['name']) ?>" class="card" autocomplete="off" data-confirm="Weet je het zeker? De huidige gegevens worden vervangen (er wordt eerst een vangnet-backup gemaakt)."><?= csrf_field() ?>
  <h2>Wat terugzetten</h2>
  <label class="check"><input type="radio" name="type" value="db" checked> <span><b>Alleen de databases</b>: gebruikers, aanvragen, templates, sleutelkluis en de certificatenlijst van de CA. De CA-sleutels en config blijven zoals ze nu zijn.</span></label>
  <label class="check"><input type="radio" name="type" value="full" <?= $full ? '' : 'disabled' ?>> <span><b>Alles</b>: ook de volumes (intermediate, portal, root-vault), config en wachtwoorden. Voor een nieuwe server of na een grote fout.<?= $full ? '' : ' <span class="mute">(niet in deze backup)</span>' ?></span></label>
  <h2>Sinds de backup</h2>
  <p>Sinds deze backup zijn er <b><?= (int)$newCerts ?></b> certificaten via het portal uitgegeven en <b><?= (int)$newRevokes ?></b> intrekkingen gedaan.</p>
  <label class="check"><input type="checkbox" name="keep" checked> <span>Intrekkingen en uitgegeven certificaten van ná de backup behouden in de CA (aanbevolen). Anders zouden ingetrokken certificaten weer als geldig gelden.
    Aanvragen en sleutels van na de backup verdwijnen wel uit het portal.</span></label>
  <h2>Herstelcode</h2>
  <input type="text" name="code" class="mono" required autocomplete="off" spellcheck="false" placeholder="RZB1-…">
  <?php confirm_fields($user); ?>
  <p class="small">Er wordt eerst een vangnet-backup van de huidige toestand gemaakt. Het portal toont tijdens het terugzetten een onderhoudspagina; <?= $full ? 'bij alles terugzetten moet je daarna opnieuw inloggen.' : 'het duurt meestal minder dan een minuut.' ?></p>
  <div class="actions"><button class="primary">Terugzetten</button> <a class="btn" href="/backup">Annuleren</a></div>
</form>
