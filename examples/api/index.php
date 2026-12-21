<?php

declare(strict_types=1);

/**
 * The API example behind PHP's built-in server:
 *
 *   SOLIS_IDENTITY_URL=http://127.0.0.1:9898 SOLIS_SERVICE_NAME=todo \
 *     php -S 127.0.0.1:8083 examples/api/index.php
 *
 * Call it with a token from solis-token:
 *
 *   export SOLIS_API_KEY=…
 *   curl -H "$(bin/solis-token --endpoint http://127.0.0.1:8083/items --header)" http://127.0.0.1:8083/items
 */

require __DIR__ . '/../autoload.php';
require __DIR__ . '/app.php';

use Solis\Session\Session;

$session = new Session(getenv('SOLIS_IDENTITY_URL') ?: 'http://127.0.0.1:9898', [
    'service_name' => getenv('SOLIS_SERVICE_NAME') ?: 'todo',
    'tenant'       => getenv('SOLIS_TENANT') ?: null, // null: the token's workspace
    'anonymous'    => true,  // no token is nobody: the open lane
    'bearer_only'  => true,  // only Authorization: Bearer, never a cookie
    'cache_dir'    => sys_get_temp_dir(), // keep the JWKS between requests
]);

$items = getenv('ITEMS_FILE') ?: sys_get_temp_dir() . '/solis-session-php-example-items.json';
\Solis\Examples\Api\handle($session, $items, (string) file_get_contents('php://input'))->send();
