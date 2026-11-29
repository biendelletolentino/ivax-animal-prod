<?php
// auth/guard.php
// ─────────────────────────────────────────────────────────────────────────────
// Drop this one-liner at the top of every protected page:
//   require_once __DIR__ . '/../auth/guard.php';
//
// Optionally restrict to a specific role:
//   require_once __DIR__ . '/../auth/guard.php';
//   guard_require_role('Admin');
// ─────────────────────────────────────────────────────────────────────────────

require_once __DIR__ . '/../config/session.php';
require_once __DIR__ . '/../config/db.php';

// ── Role → table/ID column map (mirrors login.php) ───────────────────────────
const ROLE_MAP = [
    'Admin'   => ['table' => 'admin',   'id_col' => 'admin_id'],
    'Patient' => ['table' => 'patient', 'id_col' => 'patient_id'],
    'Staff'   => ['table' => 'staff',   'id_col' => 'staff_id'],
];

/**
 * Verify the session user actually exists in the DB for their claimed role.
 * Returns true if valid, false otherwise.
 */
function guard_verify_identity(): bool {
    // Basic session fields must be present
    if (
        empty($_SESSION['logged_in'])  ||
        $_SESSION['logged_in'] !== true ||
        empty($_SESSION['user_id'])    ||
        empty($_SESSION['role'])       ||
        empty($_SESSION['username'])
    ) {
        return false;
    }

    $role = $_SESSION['role'];

    // Role must be a known one
    if (!array_key_exists($role, ROLE_MAP)) {
        return false;
    }

    $table  = ROLE_MAP[$role]['table'];
    $idCol  = ROLE_MAP[$role]['id_col'];
    $conn   = getDBConnection();

    // Confirm the session's user_id AND username both match a real row
    // for this specific role's table — prevents session tampering across roles
    $stmt = $conn->prepare(
        "SELECT 1 FROM {$table}
         WHERE {$idCol}  = ?
           AND username  = ?
         LIMIT 1"
    );
    $stmt->bind_param('ss', $_SESSION['user_id'], $_SESSION['username']);
    $stmt->execute();
    $stmt->store_result();
    $exists = $stmt->num_rows === 1;
    $stmt->close();
    $conn->close();

    return $exists;
}

/**
 * Redirect to login if the user is not authenticated
 * OR if their session identity cannot be verified in the DB.
 */
function guard_require_auth(): void {
    if (!guard_verify_identity()) {
        // Destroy the suspect session before redirecting
        session_unset();
        session_destroy();
        header('Location: ../login/Loginpage.php');
        exit;
    }
}

/**
 * Redirect to login if the user's role doesn't match $requiredRole,
 * or if DB verification fails. Automatically calls guard_require_auth().
 */
function guard_require_role(string $requiredRole): void {
    guard_require_auth(); // runs DB check first

    if ($_SESSION['role'] !== $requiredRole) {
        header('Location: ../login/Loginpage.php');
        exit;
    }
}

// Always enforce auth when this file is included
guard_require_auth();

// Performance note: the DB call happens once per page load, which is fine for a medical app where security outweighs the negligible query cost. If you later add Redis or a server-side session store, you could cache the verification result there instead of hitting MySQL every request.