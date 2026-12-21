<?php
/**
 * The page. In scope from render(): $v (the view), $c (claims), $branding, $appRoles.
 */

namespace Solis\Examples\WhoAmI;

?><!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Who am I?</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-sRIl4kxILFvY47J16cr9ZwB07vP4J8+LH7qKQnuqkuIAvNWLzeN8tE5YBujZqJLB" crossorigin="anonymous">
  <style>pre { max-height: 28rem; overflow: auto; font-size: .8rem; } .swatch { width: 32px; height: 32px; border-radius: 4px; border: 1px solid #dee2e6; }</style>
</head>
<body class="bg-light">
<?= $v['navbar'] /* identity's own HTML, fetched server-side with this session */ ?>
<main class="container py-4">
  <h1 class="h3 mb-4">Who am I? <span class="badge bg-warning text-dark fs-6 align-middle">Debug</span></h1>

  <div class="row g-4">
    <div class="col-md-6">
      <div class="card h-100">
        <div class="card-header">Identity</div>
        <div class="card-body">
          <dl class="row mb-0">
            <dt class="col-sm-4">Email</dt>
            <dd class="col-sm-8"><?= h($c['email'] ?? '') ?></dd>
            <dt class="col-sm-4">Username</dt>
            <dd class="col-sm-8"><?= h(($c['preferred_username'] ?? '') ?: '—') ?></dd>
            <dt class="col-sm-4">Workspace</dt>
            <dd class="col-sm-8"><?= h($c['tenant_name'] ?? '') ?> (<code><?= h($c['tenant'] ?? '') ?></code>)</dd>
            <dt class="col-sm-4">Roles</dt>
            <dd class="col-sm-8"><?php foreach ((array) ($c['roles'] ?? []) as $role): ?><span class="badge bg-primary me-1"><?= h($role) ?></span><?php endforeach ?></dd>
            <?php if ($appRoles !== []): ?>
            <dt class="col-sm-4">Applications</dt>
            <dd class="col-sm-8"><?php foreach ($appRoles as $app => $roles): ?><div><code><?= h($app) ?></code> <?php foreach ((array) $roles as $role): ?><span class="badge bg-secondary me-1"><?= h($role) ?></span><?php endforeach ?></div><?php endforeach ?></dd>
            <?php endif ?>
            <dt class="col-sm-4">Auth via</dt>
            <dd class="col-sm-8"><?= h(($c['auth_provider'] ?? '') ?: '—') ?></dd>
            <dt class="col-sm-4">Token prefix</dt>
            <dd class="col-sm-8"><code><?= h($v['tokenPrefix']) ?></code></dd>
            <dt class="col-sm-4">Expires</dt>
            <dd class="col-sm-8"><?= h($v['expires']) ?><?php if ($v['expiresIn'] !== ''): ?> <small class="text-muted">(in <?= h($v['expiresIn']) ?>)</small><?php endif ?></dd>
            <dt class="col-sm-4">JWKS Key ID</dt>
            <dd class="col-sm-8"><code><?= h($v['kid']) ?></code></dd>
          </dl>
        </div>
      </div>
    </div>

    <div class="col-md-6">
      <div class="card h-100">
        <div class="card-header">Branding</div>
        <div class="card-body">
          <?php if ($branding !== []): ?>
          <?php if (!empty($branding['app_name'])): ?><p class="fw-semibold mb-2"><?= h($branding['app_name']) ?></p><?php endif ?>
          <div class="d-flex gap-2 align-items-center mb-2">
            <div class="swatch" style="background: <?= h(color($branding['primary_color'] ?? '')) ?>"></div>
            <code><?= h($branding['primary_color'] ?? '') ?></code>
            <div class="swatch" style="background: <?= h(color($branding['secondary_color'] ?? '')) ?>"></div>
            <code><?= h($branding['secondary_color'] ?? '') ?></code>
          </div>
          <?php if ($v['logo'] !== ''): ?><img src="<?= h($v['logo']) ?>" style="max-height:48px" alt="logo"><?php endif ?>
          <?php else: ?>
          <p class="text-muted mb-0">No branding in this token.</p>
          <?php endif ?>
        </div>
      </div>
    </div>

    <div class="col-12">
      <div class="card">
        <div class="card-header d-flex justify-content-between align-items-center">
          <span>Verified token — full claims</span>
          <a class="btn btn-sm btn-outline-secondary" href="/whoami.json">JSON</a>
        </div>
        <div class="card-body"><pre class="mb-0"><?= h(pretty($c)) ?></pre></div>
      </div>
    </div>

    <?php foreach ($v['appTokens'] as $t): ?>
    <div class="col-12">
      <div class="card border-warning-subtle">
        <div class="card-header">
          <code><?= h($t['cookie']) ?></code> — application token, <em>not verified</em>
          <?php if ($t['application'] !== ''): ?><span class="badge bg-secondary ms-1"><?= h($t['application']) ?></span><?php endif ?>
        </div>
        <div class="card-body"><pre class="mb-0"><?= h(pretty($t['claims'])) ?></pre></div>
      </div>
    </div>
    <?php endforeach ?>

    <div class="col-12">
      <a href="<?= h($v['reauth']) ?>" class="btn btn-outline-danger">Re-authenticate</a>
    </div>
  </div>
</main>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/js/bootstrap.bundle.min.js" integrity="sha384-FKyoEForCGlyvwx9Hj09JcYn3nv7wiPVlz7YYwJrWVcXK/BmnVDxM+D2scQbITxI" crossorigin="anonymous"></script>
</body>
</html>
