<?php

declare(strict_types=1);

$path = parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
$path = is_string($path) ? $path : '/';
$file = __DIR__ . str_replace("\0", '', $path);
if ($path !== '/' && is_file($file)) {
    return false;
}

require __DIR__ . '/index.php';
