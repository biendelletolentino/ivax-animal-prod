<?php
// config/db.php

require_once __DIR__ . '/env.php';

define('DB_HOST', env('DB_HOST'));
define('DB_USER', env('DB_USER'));
define('DB_PASS', env('DB_PASS'));
define('DB_NAME', env('DB_NAME'));

$dbPortEnv = env('DB_PORT');
define('DB_PORT', $dbPortEnv !== null && $dbPortEnv !== '' ? (int) $dbPortEnv : 3306);
define('DB_SSL_CA', env('DB_SSL_CA'));

function getDBConnection(): mysqli {
    $useSSL = DB_SSL_CA !== null && DB_SSL_CA !== '';

    if (!$useSSL) {
        // ── Local / no-SSL path — identical behavior to your working version ──
        $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME, DB_PORT);

        if ($conn->connect_error) {
            error_log("Database connection failed: " . $conn->connect_error);
            die(json_encode(['success' => false, 'message' => 'Database connection failed.']));
        }

        $conn->set_charset('utf8mb4');

        // Session-level timezone — InfinityFree (and most shared hosts) don't
        // grant SUPER privilege, so SET GLOBAL time_zone won't work. This
        // numeric-offset form works for any regular DB user, and Philippines
        // has no DST so +08:00 is safe year-round.
        $conn->query("SET time_zone = '+08:00'");

        return $conn;
    }

    // ── SSL path — used only when DB_SSL_CA is set in .env (e.g. infinityfree) ──
    $conn = mysqli_init();

    $caPath = __DIR__ . '/../' . ltrim(DB_SSL_CA, '/');
    if (!file_exists($caPath)) {
        error_log("Database SSL CA certificate not found at: {$caPath}");
        die(json_encode(['success' => false, 'message' => 'Database connection failed.']));
    }

    $conn->ssl_set(null, null, $caPath, null, null);

    // $connected = @$conn->real_connect(
    //     DB_HOST, DB_USER, DB_PASS, DB_NAME, DB_PORT, null, MYSQLI_CLIENT_SSL
    // );
    $connected = @$conn->real_connect(
        DB_HOST, DB_USER, DB_PASS, DB_NAME, DB_PORT, null,
        MYSQLI_CLIENT_SSL | MYSQLI_CLIENT_SSL_VERIFY_SERVER_CERT
    );

    if (!$connected || $conn->connect_error) {
        error_log("Database connection failed: " . $conn->connect_error);
        die(json_encode(['success' => false, 'message' => 'Database connection failed.']));
    }

    $conn->set_charset('utf8mb4');

    // Session-level timezone — see note in the non-SSL branch above.
    $conn->query("SET time_zone = '+08:00'");

    return $conn;
}