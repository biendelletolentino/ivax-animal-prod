<?php
// auth/reset_user_pass.php
// ─────────────────────────────────────────────────────────────────────────────
// Self-service "Change Username / Password" endpoint, called from the
// profile-dropdown modal on admin/staff/patient dashboards.
//
// Security notes:
//  - Requires the caller's CURRENT password before changing anything —
//    the session alone is never enough to authorize a credential change.
//  - Re-reads the password hash straight from the DB (never trusts anything
//    cached in $_SESSION) so a stale/tampered session can't bypass the check.
//  - Username uniqueness is re-validated server-side even though the UI
//    doesn't pre-check it, since two people could submit at the same time.
//  - On password change, the session ID is regenerated (fixation defense),
//    matching the pattern used in login.php.
// ─────────────────────────────────────────────────────────────────────────────

require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/db.php';

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed.']);
    exit;
}

// ── Role → table/ID column map (mirrors auth/guard.php) ──────────────────────
const RESET_ROLE_MAP = [
    'Admin'   => ['table' => 'admin',   'id_col' => 'admin_id'],
    'Patient' => ['table' => 'patient', 'id_col' => 'patient_id'],
    'Staff'   => ['table' => 'staff',   'id_col' => 'staff_id'],
];

// ── Auth check — return JSON (never redirect) since this is an API endpoint ──
if (
    empty($_SESSION['logged_in']) ||
    $_SESSION['logged_in'] !== true ||
    empty($_SESSION['id'])         ||
    empty($_SESSION['role'])       ||
    empty($_SESSION['username'])
) {
    http_response_code(401);
    echo json_encode(['success' => false, 'message' => 'Your session has expired. Please log in again.']);
    exit;
}

$role = $_SESSION['role'];
if (!array_key_exists($role, RESET_ROLE_MAP)) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Invalid session role.']);
    exit;
}

// ── Read JSON body ────────────────────────────────────────────────────────────
$raw  = file_get_contents('php://input');
$body = json_decode($raw, true);
if (!is_array($body)) {
    $body = [];
}

$currentPassword = trim($body['current_password'] ?? '');
$newUsername     = trim($body['new_username']      ?? '');
$newPassword     = trim($body['new_password']       ?? '');

if ($currentPassword === '') {
    echo json_encode(['success' => false, 'message' => 'Current password is required.']);
    exit;
}

if ($newUsername === '' && $newPassword === '') {
    echo json_encode(['success' => false, 'message' => 'Enter a new username and/or a new password.']);
    exit;
}

if ($newPassword !== '' && strlen($newPassword) < 8) {
    echo json_encode(['success' => false, 'message' => 'New password must be at least 8 characters.']);
    exit;
}

if ($newUsername !== '' && !preg_match('/^[A-Za-z0-9_.]{3,50}$/', $newUsername)) {
    echo json_encode([
        'success' => false,
        'message' => 'Username may only contain letters, numbers, underscores, and periods (3-50 characters).'
    ]);
    exit;
}

$table = RESET_ROLE_MAP[$role]['table'];
$conn  = getDBConnection();

// ── Re-verify identity against the DB (id + username must both match) ───────
$stmt = $conn->prepare("SELECT id, username, password FROM {$table} WHERE id = ? AND username = ? LIMIT 1");
$stmt->bind_param('ss', $_SESSION['id'], $_SESSION['username']);
$stmt->execute();
$user = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$user) {
    session_unset();
    session_destroy();
    http_response_code(401);
    echo json_encode(['success' => false, 'message' => 'Session could not be verified. Please log in again.']);
    $conn->close();
    exit;
}

// ── Confirm current password ──────────────────────────────────────────────────
if (!password_verify($currentPassword, $user['password'])) {
    echo json_encode(['success' => false, 'message' => 'Current password is incorrect.']);
    $conn->close();
    exit;
}

// ── Resolve desired new username, checking uniqueness within the same table ──
$finalUsername = $user['username'];

if ($newUsername !== '' && $newUsername !== $user['username']) {
    $check = $conn->prepare("SELECT 1 FROM {$table} WHERE username = ? AND id != ? LIMIT 1");
    $check->bind_param('ss', $newUsername, $user['id']);
    $check->execute();
    $check->store_result();
    $taken = $check->num_rows > 0;
    $check->close();

    if ($taken) {
        echo json_encode(['success' => false, 'message' => 'That username is already taken.']);
        $conn->close();
        exit;
    }

    $finalUsername = $newUsername;
}

// ── Perform the update ────────────────────────────────────────────────────────
if ($newPassword !== '') {
    $hashedPassword = password_hash($newPassword, PASSWORD_DEFAULT);
    $update = $conn->prepare("UPDATE {$table} SET username = ?, password = ? WHERE id = ?");
    $update->bind_param('sss', $finalUsername, $hashedPassword, $user['id']);
} else {
    $update = $conn->prepare("UPDATE {$table} SET username = ? WHERE id = ?");
    $update->bind_param('ss', $finalUsername, $user['id']);
}

if (!$update->execute()) {
    $update->close();
    $conn->close();
    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'Failed to update credentials. Please try again.']);
    exit;
}
$update->close();
$conn->close();

// ── Keep session in sync with what's now in the DB ────────────────────────────
$_SESSION['username'] = $finalUsername;

// Regenerate session ID whenever the password changes (fixation defense,
// same pattern as the post-login step in login.php).
if ($newPassword !== '') {
    session_regenerate_id(true);
}

echo json_encode(['success' => true, 'message' => 'Credentials updated successfully.']);
exit;