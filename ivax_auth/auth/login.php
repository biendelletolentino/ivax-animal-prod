<?php
// auth/login.php — handles POST from the login form

// session_start();
require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/scheduled_tasks.php';


header('Content-Type: application/json');

// Only accept POST
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['success' => false, 'message' => 'Method not allowed.']);
    exit;
}

// ── Lockout config ────────────────────────────────────────────────────────────
const MAX_ATTEMPTS    = 5;
const LOCKOUT_MINUTES = 5;

// ── Sanitize inputs ──────────────────────────────────────────────────────────
$role     = trim($_POST['role']     ?? '');
$username = trim($_POST['username'] ?? '');
$password = trim($_POST['password'] ?? '');

if (empty($role) || empty($username) || empty($password)) {
    echo json_encode(['success' => false, 'message' => 'All fields are required.']);
    exit;
}

// ── Map role → table & redirect ──────────────────────────────────────────────
$roleMap = [
    'Admin'   => ['table' => 'admin',   'id_col' => 'admin_id',   'redirect' => '../admin/admin_dashboard.php'],
    'Patient' => ['table' => 'patient', 'id_col' => 'patient_id', 'redirect' => '../patient/patient_dashboard.php'],
    'Staff'   => ['table' => 'staff',   'id_col' => 'staff_id',   'redirect' => '../staff/staff_dashboard.php'],
];

if (!array_key_exists($role, $roleMap)) {
    echo json_encode(['success' => false, 'message' => 'Invalid role selected.']);
    exit;
}

$table    = $roleMap[$role]['table'];
$idCol    = $roleMap[$role]['id_col'];
$redirect = $roleMap[$role]['redirect'];

$conn = getDBConnection();
runLoginCleanupIfDue($conn);


// Identifier used to track attempts
$sessionId  = session_id();
$identifier = $role . ':' . $sessionId;

// ── Check existing lockout state ──────────────────────────────────────────────
$attempts    = 0;
$lockedUntil = null;

$stmt = $conn->prepare("SELECT attempts, locked_until FROM login_attempts WHERE identifier = ? LIMIT 1");
$stmt->bind_param('s', $identifier);
$stmt->execute();
$attemptRow = $stmt->get_result()->fetch_assoc();
$stmt->close();

if ($attemptRow) {
    $now = new DateTime();

    if (!empty($attemptRow['locked_until'])) {
        $lockedUntilDt = new DateTime($attemptRow['locked_until']);

        if ($now < $lockedUntilDt) {
            // Still locked out — reject before touching credentials
            $remainingSeconds = $lockedUntilDt->getTimestamp() - $now->getTimestamp();
            $remainingMinutes = (int) ceil($remainingSeconds / 60);

            echo json_encode([
                'success' => false,
                'locked'  => true,
                'message' => "Too many failed login attempts. Please try again in {$remainingMinutes} minute(s)."
            ]);
            $conn->close();
            exit;
        }

        // Lock has expired — start fresh
        $attempts = 0;
    } else {
        $attempts = (int) $attemptRow['attempts'];
    }
}

// ── Query DB for the account ─────────────────────────────────────────────────
// branch is fetched here for Admin and Staff so it can be stored in the session.
// This avoids a second DB hit on every protected page that needs to know the
// caller's assigned branch (e.g. admin_roles.php permission checks).

$hasBranch = in_array($role, ['Admin', 'Staff'], true);
$branchSelect = $hasBranch ? ', branch' : '';

$stmt = $conn->prepare(
    "SELECT id, {$idCol}, username, password, full_name, profile_image{$branchSelect}
     FROM {$table} WHERE username = ? LIMIT 1"
);

// $stmt = $conn->prepare(
//     "SELECT id, {$idCol}, username, password, full_name, profile_image, branch
//      FROM {$table} WHERE username = ? LIMIT 1"
// );
$stmt->bind_param('s', $username);
$stmt->execute();
$result = $stmt->get_result();
$user   = $result->fetch_assoc();
$stmt->close();

// ── Verify password ───────────────────────────────────────────────────────────
if (!$user || !password_verify($password, $user['password'])) {
    $newAttempts = $attempts + 1;

    if ($newAttempts >= MAX_ATTEMPTS) {
        $newLockedUntil = (new DateTime())
            ->modify('+' . LOCKOUT_MINUTES . ' minutes')
            ->format('Y-m-d H:i:s');

        $upsert = $conn->prepare(
            "INSERT INTO login_attempts (identifier, attempts, last_attempt, locked_until)
             VALUES (?, ?, NOW(), ?)
             ON DUPLICATE KEY UPDATE attempts = ?, last_attempt = NOW(), locked_until = ?"
        );
        $upsert->bind_param('sisis', $identifier, $newAttempts, $newLockedUntil, $newAttempts, $newLockedUntil);
        $upsert->execute();
        $upsert->close();

        echo json_encode([
            'success' => false,
            'locked'  => true,
            'message' => 'You have entered incorrect credentials 5 times. Please try again in ' . LOCKOUT_MINUTES . ' minutes.'
        ]);
    } else {
        $upsert = $conn->prepare(
            "INSERT INTO login_attempts (identifier, attempts, last_attempt, locked_until)
             VALUES (?, ?, NOW(), NULL)
             ON DUPLICATE KEY UPDATE attempts = ?, last_attempt = NOW(), locked_until = NULL"
        );
        $upsert->bind_param('sii', $identifier, $newAttempts, $newAttempts);
        $upsert->execute();
        $upsert->close();

        $remaining = MAX_ATTEMPTS - $newAttempts;
        $plural    = $remaining === 1 ? 'attempt' : 'attempts';

        echo json_encode([
            'success' => false,
            'message' => "Invalid username or password. {$remaining} {$plural} remaining before lockout."
        ]);
    }

    $conn->close();
    exit;
}

// ── Success: clear any attempt history for this identifier ───────────────────
$clear = $conn->prepare("DELETE FROM login_attempts WHERE identifier = ?");
$clear->bind_param('s', $identifier);
$clear->execute();
$clear->close();

// ── Regenerate session to prevent fixation ────────────────────────────────────
session_regenerate_id(true);

// full_name is stored encrypted (AES-256-GCM) in the DB; decrypt once here
// so every page that reads $_SESSION['full_name'] gets plaintext directly.
$decryptedFullName = Encryption::decrypt($user['full_name']);

// branch is stored encrypted for Admin and Staff; decrypt it here once.
// Patient table has no branch column — guard against the missing key.
// SuperAdmin has no real branch; it is stored as "—" in the DB.
// Normalize that sentinel to an empty string so permission checks work cleanly.
$decryptedBranch = '';
if (isset($user['branch']) && $user['branch'] !== '' && $user['branch'] !== null) {
    $raw = Encryption::decrypt($user['branch']) ?? '';
    $decryptedBranch = ($raw === '—') ? '' : $raw;
}


$_SESSION['id']            = $user['id'];           // UUID — used by upload/remove
$_SESSION['user_id']       = $user[$idCol];         // role-specific ID (admin_id, staff_id, …)
$_SESSION['username']      = $user['username'];
$_SESSION['full_name']     = $decryptedFullName ?? $user['full_name'];
$_SESSION['role']          = $role;
$_SESSION['logged_in']     = true;
$_SESSION['profile_image'] = $user['profile_image'] ?? '';
$_SESSION['branch']        = $decryptedBranch;      // ← NEW: plaintext branch for permission checks

// ── Write login activity log — Patient sessions only ──────────────────────
// admin_activity_logs.php only ever reports on Patient traffic, so Admin/Staff
// logins are intentionally not recorded here to avoid an unused/unread table
// growing forever. If Staff/Admin auditing is needed later, drop the
// `if ($role === 'Patient')` guard below.
if ($role === 'Patient') {
    $logId = bin2hex(random_bytes(16));
    // format as a UUID-ish string to match CHAR(36)
    $logId = sprintf('%s-%s-%s-%s-%s',
        substr($logId, 0, 8), substr($logId, 8, 4),
        substr($logId, 12, 4), substr($logId, 16, 4), substr($logId, 20, 12)
    );

    $ip        = $_SERVER['REMOTE_ADDR']     ?? null;
    $userAgent = $_SERVER['HTTP_USER_AGENT'] ?? null;
    $newSessId = session_id(); // post session_regenerate_id, this is the new one

    $logStmt = $conn->prepare(
        "INSERT INTO login_activity_log
            (id, user_table, user_id, username, role, login_at, ip_address, user_agent, session_id)
         VALUES (?, ?, ?, ?, ?, NOW(), ?, ?, ?)"
    );
    $logStmt->bind_param('ssssssss', $logId, $table, $user['id'], $user['username'], $role, $ip, $userAgent, $newSessId);
    $logStmt->execute();
    $logStmt->close();

    // Stash so logout.php can find and close this exact row
    $_SESSION['login_log_id'] = $logId;
}



$conn->close();

echo json_encode(['success' => true, 'redirect' => $redirect]);
exit;