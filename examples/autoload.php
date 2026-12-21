<?php

declare(strict_types=1);

// The examples run from a checkout without `composer install`: map the
// package's namespace onto src/, as Composer's PSR-4 autoloader would.
spl_autoload_register(static function (string $class): void {
    $prefix = 'Solis\\Session\\';
    if (str_starts_with($class, $prefix)) {
        $file = __DIR__ . '/../src/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
        if (is_file($file)) {
            require $file;
        }
    }
});
