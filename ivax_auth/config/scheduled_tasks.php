<?php
// config/scheduled_tasks.php
// Runs cron-style tasks opportunistically on real visitor page loads.
//
// CHANGED for Render: "last run" times are now stored in the database
// (table app_state) instead of files in cache/. Render's free plan wipes the
// filesystem on every restart / spin-down, which would make the 24-hour
// reminder lock disappear and re-send the same reminders again and again
// (and burn through Mailgun's 100 emails/day).
//
// One-time setup: run app_state.sql on the TiDB database.
declare(strict_types=1);

require_once __DIR__ . '/../cron/cleanup_login_attempts.php';
require_once __DIR__ . '/../cron/send_vaccination_reminders.php';
require_once __DIR__ . '/encryption.php';
require_once __DIR__ . '/blind_index.php';
require_once __DIR__ . '/mailer.php';
require_once __DIR__ . '/email_templates.php';

/**
 * Atomically "claim" a task: returns true for exactly ONE caller per interval,
 * even if several page loads arrive at the same moment.
 * Fails closed: if the table is missing or the DB errors, returns false
 * (the task is skipped and the error is logged) rather than risk re-sending.
 */
function claimScheduledTask(mysqli $db, string $key, int $intervalSeconds): bool {
    try {
        $now       = time();
        $threshold = $now - $intervalSeconds;

        // Make sure the row exists (v = 0 means "never ran").
        $ins = $db->prepare("INSERT IGNORE INTO app_state (k, v) VALUES (?, 0)");
        $ins->bind_param('s', $key);
        $ins->execute();
        $ins->close();

        // Only one caller can flip v from "old" to "now".
        $upd = $db->prepare("UPDATE app_state SET v = ? WHERE k = ? AND v <= ?");
        $upd->bind_param('isi', $now, $key, $threshold);
        $upd->execute();
        $claimed = $upd->affected_rows === 1;
        $upd->close();

        return $claimed;
    } catch (Throwable $e) {
        error_log("scheduled_tasks: could not check '{$key}' (did you run app_state.sql?): " . $e->getMessage());
        return false;
    }
}

function runLoginCleanupIfDue(mysqli $db): void {
    if (claimScheduledTask($db, 'last_login_cleanup', 900)) { // 15 min
        runLoginAttemptsCleanup($db);
    }
}

function runReminderTaskIfDue(mysqli $db): void {
    if (claimScheduledTask($db, 'last_reminder_run', 86400)) { // 24 hrs
        runVaccinationReminders($db);
    }
}

// Runs BOTH tasks. Only call from a page where a slower reminder-email run
// is acceptable (e.g. a dashboard load) — never from login.php.
function runScheduledTasksIfDue(mysqli $db): void {
    runLoginCleanupIfDue($db);
    runReminderTaskIfDue($db);
}