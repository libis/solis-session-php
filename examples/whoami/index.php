<?php

declare(strict_types=1);

/**
 * The who-am-i example behind PHP's built-in server. Run it on the same host
 * as identity, so identity's solis_session cookie reaches it (cookies are
 * per host, not per port):
 *
 *   SOLIS_IDENTITY_URL=http://127.0.0.1:9898 php -S 127.0.0.1:8084 examples/whoami/index.php
 *
 * then open http://127.0.0.1:8084/.
 */

require __DIR__ . '/../autoload.php';
require __DIR__ . '/app.php';

use Solis\Session\Session;

$identity = rtrim(getenv('SOLIS_IDENTITY_URL') ?: 'http://127.0.0.1:9898', '/');
$session  = new Session($identity, [
    // Optional: with a service name, only tokens for that service are taken.
    'service_name' => getenv('SOLIS_SERVICE_NAME') ?: null,
    'tenant'       => getenv('SOLIS_TENANT') ?: null, // where to sign in; default system
    'cache_dir'    => sys_get_temp_dir(),
]);

\Solis\Examples\WhoAmI\handle($session, $identity)->send();
