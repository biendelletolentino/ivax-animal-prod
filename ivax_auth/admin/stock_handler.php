<?php
// admin/stock_handler.php
require_once __DIR__ . '/../auth/guard.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/blind_index.php';

guard_require_role('Admin');

const SUPER_ADMIN_ID = 'S-ADMIN-2022-2026-1011';
$is_super_admin = ($_SESSION['user_id'] === SUPER_ADMIN_ID);

$db = getDBConnection();

// ── Safe redirect target ──────────────────────────────────────────────────
// Only ever send the admin back to admin_monitor_branch.php (same-origin
// path only) — never trust an arbitrary referer/param as a redirect target.
function stockHandlerRedirectUrl(string $branch): string {
    $qs = $branch !== '' ? ('?branch=' . urlencode($branch)) : '';
    return 'admin_monitor_branch.php' . $qs;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
    $action = $_POST['action'];
    $branch = trim($_POST['branch'] ?? '');

    $redirectUrl = stockHandlerRedirectUrl($branch);

    // ── ACTION: toggle_branch_status — SuperAdmin only ─────────────────────
    if ($action === 'toggle_branch_status') {
        if (!$is_super_admin) {
            $_SESSION['flash_error'] = 'Only the Chief Operating Officer can change branch status.';
            header('Location: ' . $redirectUrl);
            exit;
        }
        if ($branch === '') {
            $_SESSION['flash_error'] = 'Branch is required.';
            header('Location: ' . $redirectUrl);
            exit;
        }

        $set_active = !empty($_POST['set_active']) ? 1 : 0;

        try {
            $bIdx = BlindIndex::of($branch, 'branch_name');
            $bEnc = Encryption::encrypt($branch);
            $updatedBy = $_SESSION['username'] ?? 'unknown';

            // Match on the blind index (unique) so a branch's row is found/updated
            // regardless of encryption being non-deterministic; branch_name itself
            // is re-encrypted fresh on every write, same pattern as arv_stocks.
            $stmt = $db->prepare("
                INSERT INTO branch_status (id, branch_name, branch_name_idx, is_active, updated_by)
                VALUES (UUID(), ?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE branch_name = VALUES(branch_name), is_active = VALUES(is_active), updated_by = VALUES(updated_by)
            ");
            $stmt->bind_param('ssis', $bEnc, $bIdx, $set_active, $updatedBy);
            $stmt->execute();
            $stmt->close();

            $_SESSION['flash_success'] = htmlspecialchars($branch) . ' marked as ' . ($set_active ? 'Active' : 'Inactive') . '.';
        } catch (Exception $e) {
            error_log('stock_handler — toggle_branch_status error: ' . $e->getMessage());
            $_SESSION['flash_error'] = 'Failed to update branch status. Please try again.';
        }

        header('Location: ' . $redirectUrl);
        exit;
    }

    // ── ACTION: update_stock (existing) ─────────────────────────────────────
    $brand  = trim($_POST['brand']  ?? '');
    $amount = (int)($_POST['amount'] ?? 0);

    if ($branch === '' || $brand === '') {
        $_SESSION['flash_error'] = 'Branch and Brand are required.';
        header('Location: ' . $redirectUrl);
        exit;
    }

    if ($amount === 0) {
        $_SESSION['flash_error'] = 'Adjustment quantity cannot be zero.';
        header('Location: ' . $redirectUrl);
        exit;
    }

    try {
        $bIdx = BlindIndex::of($branch, 'branch_name');
        $bEnc = Encryption::encrypt($branch);

        if ($action === 'update_stock') {
            // The query has 5 placeholders (?)
            // 1. branch_name (s)
            // 2. branch_name_idx (s)
            // 3. brand_name (s)
            // 4. quantity (i) - initial value
            // 5. quantity (i) - value to add/subtract during update
            $stmt = $db->prepare("
                INSERT INTO arv_stocks (id, branch_name, branch_name_idx, brand_name, quantity) 
                VALUES (UUID(), ?, ?, ?, ?) 
                ON DUPLICATE KEY UPDATE quantity = GREATEST(quantity + ?, 0)
            ");

            // Corrected type string: 'sssii' (no spaces)
            $stmt->bind_param('sssii', $bEnc, $bIdx, $brand, $amount, $amount);
            $stmt->execute();
            $stmt->close();

            $verb = $amount > 0 ? 'added to' : 'deducted from';
            $_SESSION['flash_success'] = abs($amount) . ' unit(s) of ' . $brand . ' ' . $verb . ' ' . $branch . '.';
        } else {
            $_SESSION['flash_error'] = 'Unknown action.';
        }
    } catch (Exception $e) {
        error_log('stock_handler — update_stock error: ' . $e->getMessage());
        $_SESSION['flash_error'] = 'Failed to update stock. Please try again.';
    }

    header('Location: ' . $redirectUrl);
    exit;
}