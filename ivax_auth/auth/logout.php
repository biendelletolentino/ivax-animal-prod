<?php
// auth/logout.php — destroys the session and redirects to login

require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/db.php';

// ── Close the activity-log row for this session, if one exists ─────────────
if (!empty($_SESSION['login_log_id'])) {
    $conn = getDBConnection();

    $stmt = $conn->prepare(
        "UPDATE login_activity_log SET logout_at = NOW() WHERE id = ? AND logout_at IS NULL"
    );
    $stmt->bind_param('s', $_SESSION['login_log_id']);
    $stmt->execute();
    $stmt->close();
    $conn->close();
}

session_unset();
session_destroy();

// Delete session cookie
if (ini_get("session.use_cookies")) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', [
        'expires'  => time() - 42000,
        'path'     => $params['path'],
        'domain'   => $params['domain'],
        'secure'   => $params['secure'],
        'httponly' => $params['httponly'],
        'samesite' => $params['samesite'] ?? 'Lax',
    ]);
}

header('Location: ../login/Loginpage.php');
exit;