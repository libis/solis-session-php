<?php

declare(strict_types=1);

/**
 * The code handoff test app behind PHP's built-in server. Every setting comes
 * from the environment, so the same file works against a local or a deployed
 * identity (see README.md):
 *
 *   IDENTITY_BASE=http://localhost:4567/_ TENANT=mytenant SERVICE=myapp \
 *   EXCHANGE_SECRET=abc123 php -S localhost:9292 examples/handoff_test/index.php
 */

require __DIR__ . '/../autoload.php';
require __DIR__ . '/app.php';

$session = \Solis\Examples\HandoffTest\session(
    getenv('IDENTITY_BASE') ?: 'http://localhost:4567/_',
    getenv('TENANT') ?: 'mytenant',
    getenv('SERVICE') ?: 'myapp',
    (string) getenv('EXCHANGE_SECRET'),
    ['cache_dir' => sys_get_temp_dir()] // keep the JWKS between requests
);

\Solis\Examples\HandoffTest\handle($session)?->send();
