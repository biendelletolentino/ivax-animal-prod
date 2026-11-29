<?php
// config/db.php

require_once __DIR__ . '/env.php';

define('DB_HOST', env('DB_HOST'));
define('DB_USER', env('DB_USER'));
define('DB_PASS', env('DB_PASS'));
define('DB_NAME', env('DB_NAME'));

function getDBConnection(): mysqli {
    $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);

    if ($conn->connect_error) {
        error_log("Database connection failed: " . $conn->connect_error);
        die(json_encode(['success' => false, 'message' => 'Database connection failed.']));
    }

    $conn->set_charset('utf8mb4');
    return $conn;
}