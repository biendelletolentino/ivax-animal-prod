<?php
// mail_test.php — TEMPORARY. DELETE after use.
// Open: https://YOUR-APP.onrender.com/ivax_auth/mail_test.php?token=<CRON_SECRET>&to=you@example.com
// Put it in the same folder as config/ (the ivax_auth folder).
header('Content-Type: text/plain; charset=utf-8');
require __DIR__ . '/config/env.php';

$secret = (string) getenv('CRON_SECRET');
if ($secret === '' || !hash_equals($secret, (string) ($_GET['token'] ?? ''))) {
    http_response_code(403);
    exit("Forbidden.\n");
}

$to = (string) ($_GET['to'] ?? '');
if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
    exit("Add &to=your@email.com to the URL.\n");
}

echo "Mode: " . ((getenv('MAILGUN_API_KEY') && getenv('MAILGUN_DOMAIN')) ? 'Mailgun HTTPS API' : 'SMTP ' . (getenv('MAIL_HOST') ?: 'smtp.mailgun.org') . ':' . (getenv('MAIL_PORT') ?: '2525')) . "\n";
echo "From: " . (getenv('MAIL_FROM_ADDRESS') ?: '(not set)') . "\n";

require __DIR__ . '/config/mailer.php';
$ok = Mailer::send($to, 'Test', 'iVAX mail test', '<p>If you can read this, Mailgun works from Render.</p>');
echo $ok ? "SENT. Check the inbox (and spam folder).\n" : "FAILED. See Render > Logs for the 'Mailer' error line.\n";
echo "\nDelete mail_test.php now.\n";