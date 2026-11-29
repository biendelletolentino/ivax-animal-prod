<?php
// config/mailer.php
require_once __DIR__ . '/env.php';
require_once __DIR__ . '/../../vendor/autoload.php';

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

/**
 * Gmail SMTP settings — pulled from .env (SMTP_USER / SMTP_APP_PASS).
 * IMPORTANT: SMTP_APP_PASS must be a Google App Password, not your real
 * Gmail password. Generate one at: https://myaccount.google.com/apppasswords
 * (requires 2-Step Verification enabled on the Gmail account)
 */
final class Mailer
{
    private const SMTP_HOST = 'smtp.gmail.com';
    private const SMTP_PORT = 587;
    private const FROM_NAME = 'iVAX Medical Solutions';

    private static function credentials(): array
    {
        $user = $_ENV['SMTP_USER']     ?? getenv('SMTP_USER')     ?: '';
        $pass = $_ENV['SMTP_APP_PASS'] ?? getenv('SMTP_APP_PASS') ?: '';
        return [$user, $pass];
    }

    private static function newMailer(): PHPMailer
    {
        [$smtpUser, $smtpPass] = self::credentials();

        if ($smtpUser === '' || $smtpPass === '') {
            throw new Exception('SMTP_USER / SMTP_APP_PASS not set in .env');
        }

        $mail = new PHPMailer(true);
        $mail->isSMTP();
        $mail->Host       = self::SMTP_HOST;
        $mail->SMTPAuth   = true;
        $mail->Username   = $smtpUser;
        $mail->Password   = $smtpPass;
        $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
        $mail->Port       = self::SMTP_PORT;
        $mail->setFrom($smtpUser, self::FROM_NAME);
        $mail->isHTML(true);
        $mail->CharSet = 'UTF-8';
        return $mail;
    }

    /** Returns true on success, false on failure. Never throws. */
    public static function send(string $toEmail, string $toName, string $subject, string $htmlBody): bool
    {
        if ($toEmail === '' || !filter_var($toEmail, FILTER_VALIDATE_EMAIL)) {
            error_log("Mailer: invalid recipient email '{$toEmail}'");
            return false;
        }

        try {
            $mail = self::newMailer();
            $mail->addAddress($toEmail, $toName);
            $mail->Subject = $subject;
            $mail->Body    = $htmlBody;
            $mail->AltBody = strip_tags(str_replace(['<br>', '<br/>', '<br />'], "\n", $htmlBody));
            $mail->send();
            return true;
        } catch (Exception $e) {
            error_log('Mailer error: ' . $e->getMessage());
            return false;
        }
    }
}