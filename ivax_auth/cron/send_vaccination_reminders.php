<?php
// cron/send_vaccination_reminders.php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';

// Named reminderDoseSchedule() (not doseSchedule()) specifically to avoid a
// fatal "Cannot redeclare" collision — several dashboard files independently
// declare their own top-level doseSchedule(), and this file gets pulled in
// via config/scheduled_tasks.php on those same pages.
function reminderDoseSchedule(string $category): array {
    if ($category === 'I')       return [];
    if ($category === 'Booster') return ['Day 0' => 0, 'Day 3' => 3];
    return ['Day 0' => 0, 'Day 3' => 3, 'Day 7' => 7, 'Day 21/28' => 21];
}

function runVaccinationReminders(mysqli $db): int {
    $logFile = __DIR__ . '/reminder_log.txt';
    $logLine = function (string $msg) use ($logFile): void {
        $ts = (new DateTime('now'))->format('Y-m-d H:i:s');
        file_put_contents($logFile, "[{$ts}] {$msg}\n", FILE_APPEND);
    };

    $logLine('── Run started ──');

    $sql = "
        SELECT pr.id, pr.patient_no, pr.patient_name, pr.email, pr.exp_category,
               pr.record_status, pr.date_exposure
        FROM patient_record pr
        INNER JOIN (
            SELECT patient_name_idx, MAX(created_at) AS latest_at
            FROM patient_record GROUP BY patient_name_idx
        ) latest ON pr.patient_name_idx = latest.patient_name_idx
                 AND pr.created_at = latest.latest_at
        WHERE pr.record_status_idx = ?
    ";
    $ongoingIdx = BlindIndex::of('Ongoing', 'record_status');
    $stmt = $db->prepare($sql);
    $stmt->bind_param('s', $ongoingIdx);
    $stmt->execute();
    $rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $stmt->close();

    $logLine('Checked ' . count($rows) . ' ongoing patient(s).');

    $sent = 0;
    foreach ($rows as $row) {
        $category = Encryption::decrypt($row['exp_category']);
        $schedule = reminderDoseSchedule($category);
        if (empty($schedule)) continue;

        $email = $row['email'] ? Encryption::decrypt($row['email']) : '';
        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) continue;

        $name    = Encryption::decrypt($row['patient_name']);
        $dateExp = $row['date_exposure'] ? Encryption::decrypt($row['date_exposure']) : '';

        $dstmt = $db->prepare(
            "SELECT dose_label, dose_date FROM vaccination_doses WHERE record_id = ?"
        );
        $dstmt->bind_param('s', $row['id']);
        $dstmt->execute();
        $doseRows = $dstmt->get_result()->fetch_all(MYSQLI_ASSOC);
        $dstmt->close();

        $administered = [];
        $baseline = $dateExp;
        foreach ($doseRows as $d) {
            if ($d['dose_date'] !== null) $administered[$d['dose_label']] = $d['dose_date'];
            if ($d['dose_label'] === 'Day 0' && $d['dose_date'] !== null) $baseline = $d['dose_date'];
        }
        if ($baseline === '') continue;

        foreach ($schedule as $label => $offsetDays) {
            if (isset($administered[$label])) continue;

            try {
                $dt = new DateTime($baseline);
                $dt->modify("+{$offsetDays} days");
            } catch (Exception $e) { continue; }

            $due   = $dt->format('Y-m-d');
            $today = new DateTime('today');
            $daysDiff = (int)$today->diff($dt)->format('%r%a');

            $shouldNotify = in_array($daysDiff, [1, 0, -1, -3, -7], true);
            if (!$shouldNotify) break;

            $overdue = $daysDiff < 0;
            $html = EmailTemplates::doseReminder($name, $row['patient_no'], $label, $due, $overdue);

            $ok = Mailer::send($email, $name, "iVAX Reminder — {$label} Dose", $html);
            if ($ok) {
                $sent++;
                $logLine("SENT → {$name} ({$email}) — {$label} due {$due}" . ($overdue ? ' [OVERDUE]' : ''));
            } else {
                $logLine("FAILED → {$name} ({$email}) — {$label} due {$due} — Mailer::send returned false");
            }
            break;
        }
    }

    $logLine("Run complete. Emails sent: {$sent}");
    return $sent;
}

// ── HTTP entry point — still works for manual visits / InfinityFree Cron Jobs
if (basename($_SERVER['SCRIPT_FILENAME'] ?? '') === basename(__FILE__)) {
    require_once __DIR__ . '/../config/env.php';
    require_once __DIR__ . '/../config/encryption.php';
    require_once __DIR__ . '/../config/blind_index.php';
    require_once __DIR__ . '/../config/mailer.php';
    require_once __DIR__ . '/../config/email_templates.php';
    header('Content-Type: text/plain');

    $expectedToken = env('CRON_SECRET');
    $providedToken = $_GET['token'] ?? '';
    if ($expectedToken === null || $expectedToken === '' || !hash_equals((string)$expectedToken, (string)$providedToken)) {
        http_response_code(403);
        echo "Forbidden.\n";
        exit;
    }

    $db = getDBConnection();
    $sent = runVaccinationReminders($db);
    echo "Reminder run complete. Emails sent: {$sent}\n";
}