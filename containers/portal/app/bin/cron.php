<?php
// Wordt elke 5 minuten door rzpki-ops (root-timer op de host) aangeroepen:
//   podman exec -u www-data rzpki-portal php /var/www/rzpki/bin/cron.php
// Stuurt meldingen over updates, backups en verlopende certificaten, plant netwerkscans en werkt Home Assistant bij.
declare(strict_types=1);

namespace RzPKI;

if (PHP_SAPI !== 'cli') {
    exit(1);
}
foreach (glob(__DIR__ . '/../src/*.php') as $f) {
    require_once $f;
}
require_once __DIR__ . '/../views/_ui.php';
App::boot();
foreach ([[Ops::class, 'cron'], [Network::class, 'cron'], [Monitor::class, 'cron']] as $job) {
    try {
        $job();
    } catch (\Throwable $e) {
        error_log('cron ' . $job[0] . ': ' . $e->getMessage());
    }
}
