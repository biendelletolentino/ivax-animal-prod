<?php
// config/email_templates.php

final class EmailTemplates
{
    private static function wrap(string $title, string $bodyHtml): string
    {
        return <<<HTML
        <div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;">
            <div style="background:#0d6efd;color:#fff;padding:16px 24px;border-radius:8px 8px 0 0;">
                <h2 style="margin:0;">iVAX Medical Solutions</h2>
            </div>
            <div style="border:1px solid #e9ecef;border-top:0;padding:24px;border-radius:0 0 8px 8px;">
                <h3 style="margin-top:0;color:#212529;">{$title}</h3>
                {$bodyHtml}
                <p style="color:#6c757d;font-size:12px;margin-top:24px;border-top:1px solid #e9ecef;padding-top:12px;">
                    This is an automated message. Please do not reply directly to this email.
                </p>
            </div>
        </div>
        HTML;
    }

    /** Welcome email: portal credentials + initial vaccination schedule. */
    public static function welcomeWithSchedule(
        string $patientName,
        string $patientNo,
        string $username,
        string $password,
        array $doseSchedule // [ ['label'=>'Day 0','due'=>'2026-08-10'], ... ]
    ): string {
        $rows = '';
        foreach ($doseSchedule as $d) {
            $rows .= "<tr>
                <td style='padding:8px;border-bottom:1px solid #e9ecef;'>{$d['label']}</td>
                <td style='padding:8px;border-bottom:1px solid #e9ecef;'>{$d['due']}</td>
            </tr>";
        }
        $scheduleTable = $doseSchedule
            ? "<table style='width:100%;border-collapse:collapse;margin-top:8px;'>
                 <tr style='background:#f8f9fa;'>
                    <th style='text-align:left;padding:8px;'>Dose</th>
                    <th style='text-align:left;padding:8px;'>Expected Date</th>
                 </tr>{$rows}
               </table>"
            : "<p style='color:#6c757d;'>No further ARV doses scheduled for this exposure category.</p>";

        $body = "
            <p>Hello <strong>{$patientName}</strong>,</p>
            <p>Your patient record (<strong>{$patientNo}</strong>) has been created. A patient portal account has also been set up for you:</p>
            <table style='width:100%;border-collapse:collapse;margin:16px 0;background:#f8f9fa;border-radius:6px;'>
                <tr><td style='padding:10px;font-weight:bold;width:120px;'>Username</td><td style='padding:10px;'>{$username}</td></tr>
                <tr><td style='padding:10px;font-weight:bold;'>Password</td><td style='padding:10px;'>{$password}</td></tr>
            </table>
            <p style='color:#dc3545;font-size:13px;'>For your security, please log in and change your password as soon as possible.</p>
            <p style='margin-top:8px;'><a href='https://ivaxms-animal.infinityfreeapp.com/ivax_auth/login/Loginpage.php' style='color:#0d6efd;text-decoration:underline;font-weight:bold;'><u>Log in to your patient portal</u></a></p>
            <h4 style='margin-top:24px;'>Your Anti-Rabies Vaccination Schedule</h4>
            {$scheduleTable}
        ";
        return self::wrap('Welcome to Your Patient Portal', $body);
    }

    /** Sent when a record/dose schedule is updated after a visit. */
    public static function scheduleUpdated(
        string $patientName,
        string $patientNo,
        array $doseSchedule
    ): string {
        $rows = '';
        foreach ($doseSchedule as $d) {
            $statusColor = $d['administered'] ? '#198754' : '#856404';
            $statusText  = $d['administered'] ? 'Administered on ' . $d['date'] : 'Upcoming — due ' . ($d['due'] ?? 'TBD');
            $rows .= "<tr>
                <td style='padding:8px;border-bottom:1px solid #e9ecef;'>{$d['label']}</td>
                <td style='padding:8px;border-bottom:1px solid #e9ecef;color:{$statusColor};'>{$statusText}</td>
            </tr>";
        }
        $body = "
            <p>Hello <strong>{$patientName}</strong>,</p>
            <p>Your vaccination record (<strong>{$patientNo}</strong>) has been updated. Here is your current schedule:</p>
            <table style='width:100%;border-collapse:collapse;margin-top:8px;'>
                <tr style='background:#f8f9fa;'><th style='text-align:left;padding:8px;'>Dose</th><th style='text-align:left;padding:8px;'>Status</th></tr>
                {$rows}
            </table>
        ";
        return self::wrap('Vaccination Schedule Update', $body);
    }

    /** Reminder for a due or overdue dose (used by the cron job). */
    public static function doseReminder(string $patientName, string $patientNo, string $doseLabel, string $dueDate, bool $overdue): string
    {
        $banner = $overdue
            ? "<p style='background:#f8d7da;color:#842029;padding:10px;border-radius:6px;'>Your <strong>{$doseLabel}</strong> dose was due on <strong>{$dueDate}</strong> and is now overdue. Please visit your branch as soon as possible.</p>"
            : "<p style='background:#fff3cd;color:#856404;padding:10px;border-radius:6px;'>Reminder: your <strong>{$doseLabel}</strong> dose is due on <strong>{$dueDate}</strong>.</p>";

        $body = "<p>Hello <strong>{$patientName}</strong> ({$patientNo}),</p>{$banner}";
        return self::wrap('Vaccination Dose Reminder', $body);
    }
}