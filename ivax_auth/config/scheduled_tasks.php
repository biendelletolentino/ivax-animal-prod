<?php
// config/scheduled_tasks.php
// Runs cron-style tasks opportunistically on real visitor page loads,
// since InfinityFree's anti-bot JS challenge blocks external cron pingers.
declare(strict_types=1);

require_once __DIR__ . '/../cron/cleanup_login_attempts.php';
require_once __DIR__ . '/../cron/send_vaccination_reminders.php';
require_once __DIR__ . '/encryption.php';
require_once __DIR__ . '/blind_index.php';
require_once __DIR__ . '/mailer.php';
require_once __DIR__ . '/email_templates.php';

function runLoginCleanupIfDue(mysqli $db): void {
    $cacheDir = __DIR__ . '/../cache';
    if (!is_dir($cacheDir)) @mkdir($cacheDir, 0755, true);

    $lock = $cacheDir . '/last_login_cleanup.txt';
    if (time() - (int)@file_get_contents($lock) >= 900) { // 15 min
        @file_put_contents($lock, (string) time());
        runLoginAttemptsCleanup($db);
    }
}

function runReminderTaskIfDue(mysqli $db): void {
    $cacheDir = __DIR__ . '/../cache';
    if (!is_dir($cacheDir)) @mkdir($cacheDir, 0755, true);

    $lock = $cacheDir . '/last_reminder_run.txt';
    if (time() - (int)@file_get_contents($lock) >= 86400) { // 24 hrs
        @file_put_contents($lock, (string) time());
        runVaccinationReminders($db);
    }
}

// Runs BOTH tasks. Only call from a page where a slower reminder-email run
// is acceptable (e.g. a dashboard load) — never from login.php.
function runScheduledTasksIfDue(mysqli $db): void {
    runLoginCleanupIfDue($db);
    runReminderTaskIfDue($db);
}