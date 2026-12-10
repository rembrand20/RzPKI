<?php namespace RzPKI; $p = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$nav = function (string $href, string $label, bool $on) { echo '<a class="item' . ($on ? ' on' : '') . '" href="' . $href . '">' . $label . '</a>'; }; ?>
<!doctype html>
<html lang="nl">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title><?= e($title ?? 'RzPKI') ?></title>
<link rel="stylesheet" href="/assets/style.css">
</head>
<body>
<header><div class="nav">
  <a class="logo" href="/">Rz<span>PKI</span></a>
  <?php if ($user): ?>
    <?php $nav('/', 'Dashboard', $p === '/'); ?>
    <?php $nav('/certs', 'Certificaten', str_starts_with($p, '/certs')); ?>
    <?php if (App::can('approver')): $n = count(Requests::list(null, 'pending')); ?>
      <a class="item<?= str_starts_with($p, '/pending') ? ' on' : '' ?>" href="/pending">Pending<?= $n ? " <span class=\"badge\">$n</span>" : '' ?></a>
    <?php endif; ?>
    <?php $nav('/request', '+ Aanvragen', $p === '/request'); ?>
    <?php $nav('/requests', 'Mijn aanvragen', str_starts_with($p, '/requests')); ?>
    <?php $nav('/acme', 'ACME &amp; CLI', in_array($p, ['/acme', '/downloads', '/tokens'], true)); ?>
    <?php if (App::can('approver')) $nav('/gpg', 'RPM-signing', str_starts_with($p, '/gpg')); ?>
    <?php if ($user['role'] === 'admin'): ?>
      <?php $nav('/pki', 'PKI', str_starts_with($p, '/pki')); ?>
      <?php $nav('/settings', 'Instellingen', $p === '/settings'); ?>
      <?php $nav('/users', 'Gebruikers', $p === '/users' || $p === '/audit'); ?>
    <?php endif; ?>
    <span class="sp"></span>
    <a class="item" href="/account"><?= e($user['username']) ?> · <?= e(App::ROLES[$user['role']]) ?></a>
    <a class="item" href="/logout">Uitloggen</a>
  <?php endif; ?>
</div></header>
<main>
<?php foreach ($flashes as [$k, $m]): ?><div class="flash <?= e($k) ?>"><?= e($m) ?></div><?php endforeach; ?>
<?= $content ?>
</main>
<script src="/assets/app.js"></script>
</body>
</html>
