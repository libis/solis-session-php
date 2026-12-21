<?php

declare(strict_types=1);

/**
 * The policy example behind PHP's built-in server, with OPA beside it:
 *
 *   docker compose -f examples/policy/compose.yaml up -d opa
 *   SOLIS_SERVICE_NAME=todo php -S 127.0.0.1:8088 examples/policy/index.php
 *   curl http://127.0.0.1:8088/records
 *   curl -H "$(bin/solis-token --endpoint http://127.0.0.1:8088/records --header)" http://127.0.0.1:8088/records
 */

require __DIR__ . '/../autoload.php';
require __DIR__ . '/app.php';

use Solis\Session\Session;

$session = new Session(getenv('SOLIS_IDENTITY_URL') ?: 'http://127.0.0.1:9898', [
    'service_name' => getenv('SOLIS_SERVICE_NAME') ?: 'todo',
    'anonymous'    => true,  // no token is "anyone": the policy decides what that may see
    'bearer_only'  => true,  // only Authorization: Bearer
    'opa_url'      => getenv('SOLIS_OPA_URL') ?: 'http://127.0.0.1:8181',
    // policy_fail 'closed' (the default): no answer from OPA is a refusal.
    'cache_dir'    => sys_get_temp_dir(),
]);

$records = getenv('RECORDS_FILE') ?: sys_get_temp_dir() . '/solis-session-php-example-records.json';
\Solis\Examples\Policy\handle($session, $records, (string) file_get_contents('php://input'))->send();
