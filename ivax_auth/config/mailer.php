<?php
// config/mailer.php
//
// Sends mail through Mailgun.
//   Mode 1 (preferred on Render free): Mailgun HTTPS API (needs MAILGUN_API_KEY + MAILGUN_DOMAIN).
//             Uses port 443, so Render's SMTP port block does not matter.
//   Mode 2 (fallback): SMTP through PHPMailer, default smtp.mailgun.org:2525.
//             Port 2525 is NOT in Render's documented blocked list (25/465/587) — test it.
//
// Required environment variables
//   MAIL_FROM_ADDRESS   e.g. no-reply@mg.yourdomain.com  (must belong to your verified Mailgun domain)
//   MAIL_FROM_NAME      optional, default "iVAX Medical Solutions"
// API mode
//   MAILGUN_API_KEY     your private API key
//   MAILGUN_DOMAIN      e.g. mg.yourdomain.com  (or the sandbox domain while testing)
//   MAILGUN_REGION      "us" (default) or "eu"
// SMTP mode (used only when MAILGUN_API_KEY is not set)
//   SMTP_USER           e.g. postmaster@mg.yourdomain.com
//   SMTP_APP_PASS       the Mailgun SMTP password
//   MAIL_HOST           optional, default smtp.mailgun.org
//   MAIL_PORT           optional, default 2525
require_once __DIR__ . '/env.php';

final class Mailer
{
    private const DEFAULT_FROM_NAME = 'iVAX Medical Solutions';

    /** Remove characters that could break headers or the "Name <email>" format. */
    private static function clean(string $value): string
    {
        return trim(preg_replace('/[\r\n<>"]+/', ' ', $value));
    }

    private static function fromAddress(): string
    {
        $from = (string) env('MAIL_FROM_ADDRESS', '');
        if ($from === '') {
            $from = (string) env('SMTP_USER', '');
        }
        return $from;
    }

    private static function fromName(): string
    {
        return self::clean((string) env('MAIL_FROM_NAME', self::DEFAULT_FROM_NAME));
    }

    private static function plainText(string $htmlBody): string
    {
        return strip_tags(str_replace(['<br>', '<br/>', '<br />'], "\n", $htmlBody));
    }

    /** Returns true on success, false on failure. Never throws. */
    public static function send(string $toEmail, string $toName, string $subject, string $htmlBody): bool
    {
        if ($toEmail === '' || !filter_var($toEmail, FILTER_VALIDATE_EMAIL)) {
            error_log("Mailer: invalid recipient email '{$toEmail}'");
            return false;
        }

        $from = self::fromAddress();
        if ($from === '' || !filter_var($from, FILTER_VALIDATE_EMAIL)) {
            error_log('Mailer: MAIL_FROM_ADDRESS is not set or not a valid email address.');
            return false;
        }

        $subject = self::clean($subject);
        $toName  = self::clean($toName);

        try {
            $apiKey = (string) env('MAILGUN_API_KEY', '');
            $domain = (string) env('MAILGUN_DOMAIN', '');

            if ($apiKey !== '' && $domain !== '' && function_exists('curl_init')) {
                return self::sendViaMailgunApi($apiKey, $domain, $from, $toEmail, $toName, $subject, $htmlBody);
            }
            return self::sendViaSmtp($from, $toEmail, $toName, $subject, $htmlBody);
        } catch (Throwable $e) {
            error_log('Mailer error: ' . $e->getMessage());
            return false;
        }
    }

    // ── Mode 1: Mailgun HTTPS API ────────────────────────────────────────────
    private static function sendViaMailgunApi(
        string $apiKey, string $domain, string $from,
        string $toEmail, string $toName, string $subject, string $htmlBody
    ): bool {
        $region = strtolower((string) env('MAILGUN_REGION', 'us'));
        $base   = $region === 'eu' ? 'https://api.eu.mailgun.net' : 'https://api.mailgun.net';
        $url    = $base . '/v3/' . rawurlencode($domain) . '/messages';

        $to = $toName !== '' ? "{$toName} <{$toEmail}>" : $toEmail;

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => [
                'from'    => self::fromName() . " <{$from}>",
                'to'      => $to,
                'subject' => $subject,
                'html'    => $htmlBody,
                'text'    => self::plainText($htmlBody),
            ],
            CURLOPT_USERPWD        => 'api:' . $apiKey,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 8,
            CURLOPT_TIMEOUT        => 20,
        ]);

        $response = curl_exec($ch);
        $status   = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $curlErr  = curl_error($ch);
        curl_close($ch);

        if ($response === false) {
            error_log('Mailer (Mailgun API) cURL error: ' . $curlErr);
            return false;
        }
        if ($status < 200 || $status >= 300) {
            error_log("Mailer (Mailgun API) HTTP {$status}: " . substr((string) $response, 0, 300));
            return false;
        }
        return true;
    }

    // ── Mode 2: SMTP via PHPMailer ───────────────────────────────────────────
    private static function sendViaSmtp(
        string $from, string $toEmail, string $toName, string $subject, string $htmlBody
    ): bool {
        $autoload = __DIR__ . '/../../vendor/autoload.php';
        if (!is_file($autoload)) {
            error_log('Mailer: PHPMailer autoload not found at ' . $autoload);
            return false;
        }
        require_once $autoload;

        $smtpUser = (string) env('SMTP_USER', '');
        $smtpPass = (string) (getenv('SMTP_APP_PASS') ?: ($_ENV['SMTP_APP_PASS'] ?? ''));
        if ($smtpUser === '' || $smtpPass === '') {
            error_log('Mailer: SMTP_USER / SMTP_APP_PASS not set.');
            return false;
        }

        $mail = new \PHPMailer\PHPMailer\PHPMailer(true);
        $mail->isSMTP();
        $mail->Host       = (string) env('MAIL_HOST', 'smtp.mailgun.org');
        $mail->Port       = (int) env('MAIL_PORT', 2525);
        $mail->SMTPAuth   = true;
        $mail->Username   = $smtpUser;
        $mail->Password   = $smtpPass;
        $mail->SMTPSecure = \PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_STARTTLS;
        $mail->Timeout    = 15;
        $mail->setFrom($from, self::fromName());
        $mail->addAddress($toEmail, $toName);
        $mail->isHTML(true);
        $mail->CharSet = 'UTF-8';
        $mail->Subject = $subject;
        $mail->Body    = $htmlBody;
        $mail->AltBody = self::plainText($htmlBody);
        $mail->send();
        return true;
    }
}