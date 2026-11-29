<?php
// config/session.php

require_once __DIR__ . '/env.php';

if (session_status() === PHP_SESSION_NONE) {

    // Respect SESSION_SECURE from .env; fall back to auto-detecting HTTPS
    $secureOverride = env('SESSION_SECURE');           // true | false | null (blank)
    if ($secureOverride === null) {
        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
                || (!empty($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https');
    } else {
        $isHttps = (bool) $secureOverride;
    }

    session_set_cookie_params([
        'lifetime' => (int) env('SESSION_LIFETIME', 0),
        'path'     => '/',
        'domain'   => '',
        'secure'   => $isHttps,
        'httponly' => true,
        'samesite' => env('SESSION_SAMESITE', 'Lax'),
    ]);

    session_start();
}