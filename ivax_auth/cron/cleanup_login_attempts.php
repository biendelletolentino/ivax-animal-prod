<?php
// cron/cleanup_login_attempts.php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';

function runLoginAttemptsCleanup(mysqli $db): int {
    $stmt = $db->prepare("DELETE FROM login_attempts WHERE last_attempt < NOW() - INTERVAL 15 MINUTE");
    $stmt->execute();
    $deleted = $stmt->affected_rows;
    $stmt->close();
    return $deleted;
}

// ── HTTP entry point — still works for manual visits / InfinityFree Cron Jobs
if (basename($_SERVER['SCRIPT_FILENAME'] ?? '') === basename(__FILE__)) {
    require_once __DIR__ . '/../config/env.php';
    header('Content-Type: text/plain');

    $expectedToken = env('CRON_SECRET');
    $providedToken = $_GET['token'] ?? '';

    if ($expectedToken === null || $expectedToken === '' || !hash_equals((string)$expectedToken, (string)$providedToken)) {
        http_response_code(403);
        echo "Forbidden.\n";
        exit;
    }

    $db = getDBConnection();
    $deleted = runLoginAttemptsCleanup($db);
    echo "Cleanup complete. Rows deleted: {$deleted}\n";
}