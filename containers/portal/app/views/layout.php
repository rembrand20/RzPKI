<?php namespace RzPKI; $p = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
// Iconen (24x24, lijn) voor de zijbalk
$ic = [
    'dash' => '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
    'certs' => '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h7"/><path d="M14 3l5 5v3"/><path d="M14 3v5h5"/><circle cx="17.5" cy="16" r="2.8"/><path d="M16 18.5 15.5 22l2-1 2 1-.5-3.5"/>',
    'pending' => '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    'new' => '<circle cx="12" cy="12" r="9"/><path d="M12 8v8M8 12h8"/>',
    'mine' => '<path d="M9 6h11M9 12h11M9 18h11"/><circle cx="4.5" cy="6" r="1.2"/><circle cx="4.5" cy="12" r="1.2"/><circle cx="4.5" cy="18" r="1.2"/>',
    'acme' => '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M12 15h5"/>',
    'ssh' => '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
    'deploy' => '<path d="M12 3v11M7.5 9.5 12 14l4.5-4.5"/><path d="M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"/>',
    'key' => '<circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 8.7-8.7M16 7l3 3M18.5 4.5l2 2"/>',
    'rpm' => '<path d="M21 8 12 3 3 8v8l9 5 9-5z"/><path d="m3 8 9 5 9-5M12 13v8"/>',
    'pki' => '<path d="M12 3 4 6v6c0 4.5 3.4 8 8 9 4.6-1 8-4.5 8-9V6z"/><rect x="9" y="11" width="6" height="5" rx="1"/><path d="M10 11V9.5a2 2 0 0 1 4 0V11"/>',
    'tpl' => '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/>',
    'settings' => '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
    'net' => '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
    'upd' => '<path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20 4v5h-5"/><path d="M12 8v5l3 2"/>',
    'bak' => '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6"/><path d="M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>',
    'users' => '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M16 4.5a3.5 3.5 0 0 1 0 7M21.5 20a6.5 6.5 0 0 0-4-6"/>',
    'account' => '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
    'logout' => '<path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3"/><path d="m10 16-4-4 4-4M6 12h10"/>',
];
$nav = function (string $href, string $icon, string $label, bool $on, string $extra = '') use ($ic) {
    echo '<a class="' . ($on ? 'on' : '') . '" href="' . $href . '"' . ($on ? ' aria-current="page"' : '') . '><svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">'
        . $ic[$icon] . '</svg><span>' . $label . '</span>' . $extra . '</a>';
}; ?>
<!doctype html>
<html lang="nl">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title><?= e(($title ?? '') !== '' ? $title . ' · ' . Brand::NAME : Brand::NAME) ?></title>
<script src="/assets/theme.js"></script>
<?= Brand::head() ?>
<link rel="stylesheet" href="/assets/style.css?v=<?= @filemtime(__DIR__ . '/../public/assets/style.css') ?>">
</head>
<?php if (!$user): ?>
<body class="auth">
<div class="login-wrap">
  <?= Brand::hudBg() ?>
  <div class="login-col<?= !empty($wide) ? ' wide' : '' ?>">
    <div class="brand-big"><?= Brand::logo(true) ?></div>
    <?php foreach ($flashes as [$k, $m]) flash_box($k, $m); ?>
    <?= $content ?>
    <div class="theme-seg small-seg" role="group" aria-label="Thema">
      <button type="button" data-theme-set="auto">Auto</button><button type="button" data-theme-set="light">Licht</button><button type="button" data-theme-set="dark">Donker</button>
    </div>
  </div>
</div>
<?php else: ?>
<body>
<div class="app">
<aside class="side">
  <div class="side-top">
    <a class="brand" href="/"><?= Brand::logo() ?></a>
    <label class="nav-toggle" for="nav-t" aria-label="Menu"><svg viewBox="0 0 24 24" width="22" height="22"><path d="M4 7h16M4 12h16M4 17h16"/></svg></label>
  </div>
  <input type="checkbox" id="nav-t" class="nav-t" hidden>
  <div class="side-body">
  <nav>
    <?php $nav('/', 'dash', 'Dashboard', $p === '/'); ?>
    <?php $nav('/certs', 'certs', 'Certificaten', str_starts_with($p, '/certs')); ?>
    <?php if (App::can('approver')) { $n = count(Requests::list(null, 'pending'));
        $nav('/pending', 'pending', 'Pending', str_starts_with($p, '/pending'), $n ? '<b class="badge">' . $n . '</b>' : ''); } ?>
    <?php $nav('/request', 'new', 'Aanvragen', $p === '/request'); ?>
    <?php $nav('/requests', 'mine', 'Mijn aanvragen', str_starts_with($p, '/requests')); ?>
    <?php $nav('/acme', 'acme', 'ACME &amp; CLI', in_array($p, ['/acme', '/downloads'], true)); ?>
    <?php $nav('/tokens', 'key', 'API-tokens', $p === '/tokens'); ?>
    <?php $nav('/deployments', 'deploy', 'Installaties', $p === '/deployments'); ?>
    <?php if (App::setting('ssh_enabled') === '1' || $user['role'] === 'admin') $nav('/ssh', 'ssh', 'SSH', str_starts_with($p, '/ssh')); ?>
    <?php if (App::can('approver')) $nav('/gpg', 'rpm', 'RPM-signing', str_starts_with($p, '/gpg')); ?>
    <?php if ($user['role'] === 'admin'): ?>
      <div class="grp">Beheer</div>
      <?php $nav('/pki', 'pki', 'PKI', str_starts_with($p, '/pki')); ?>
      <?php $na = TemplateAccess::pendingCount(); $nav('/templates', 'tpl', 'Templates', str_starts_with($p, '/templates'), $na ? '<b class="badge" title="Toegangsverzoeken">' . $na . '</b>' : ''); ?>
      <?php $ne = Network::badgeCount(); $nav('/network', 'net', 'Netwerk', str_starts_with($p, '/network'), $ne ? '<b class="badge" title="Diensten met een fout">' . $ne . '</b>' : ''); ?>
      <?php $nav('/settings', 'settings', 'Instellingen', $p === '/settings'); ?>
      <?php $nav('/users', 'users', 'Gebruikers', $p === '/users' || $p === '/audit'); ?>
      <?php $nav('/backup', 'bak', 'Backup', str_starts_with($p, '/backup')); ?>
      <?php $upd = !empty(Ops::status()['version']['available']); $nav('/updates', 'upd', 'Updates', $p === '/updates', $upd ? '<b class="badge" title="Update beschikbaar">1</b>' : ''); ?>
    <?php endif; ?>
  </nav>
  <div class="side-foot">
    <div class="theme-seg" role="group" aria-label="Thema">
      <button type="button" data-theme-set="auto" title="Volgt je systeem">Auto</button><button type="button" data-theme-set="light">Licht</button><button type="button" data-theme-set="dark">Donker</button>
    </div>
    <nav>
      <?php $nav('/account', 'account', e($user['username']) . ' <small>' . e(App::ROLES[$user['role']]) . '</small>', $p === '/account'); ?>
      <?php $nav('/logout', 'logout', 'Uitloggen', false); ?>
    </nav>
  </div>
  </div>
</aside>
<main>
<?php foreach ($flashes as [$k, $m]) flash_box($k, $m); ?>
<?= $content ?>
</main>
</div>
<?php endif; ?>
<script src="/assets/app.js?v=<?= @filemtime(__DIR__ . '/../public/assets/app.js') ?>"></script>
</body>
</html>
