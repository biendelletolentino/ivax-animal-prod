<?php
// cron/run_scheduled.php
// ONE URL for an external pinger (cron-job.org etc.) to call.
// Safe to call as often as you like: each task is claimed in the database
// (app_state table), so reminders go out at most once per 24 h and the
// login-attempts cleanup at most once per 15 min — no duplicate emails.
//
//   https://YOUR-APP.onrender.com/ivax_auth/cron/run_scheduled.php?token=<CRON_SECRET>
declare(strict_types=1);

require_once __DIR__ . '/../config/env.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/scheduled_tasks.php';

header('Content-Type: text/plain');

$expectedToken = env('CRON_SECRET');
$providedToken = $_GET['token'] ?? '';
if ($expectedToken === null || $expectedToken === '' || !hash_equals((string)$expectedToken, (string)$providedToken)) {
    http_response_code(403);
    echo "Forbidden.\n";
    exit;
}

// A reminder run can take a while; keep going even if the pinger gives up waiting.
ignore_user_abort(true);
set_time_limit(300);

$db = getDBConnection();
runLoginCleanupIfDue($db);
runReminderTaskIfDue($db);

echo "Scheduled tasks checked at " . date('Y-m-d H:i:s T') . "\n";