<?php
// admin/admin_roles.php  — Role-hierarchy enforced:
//   SuperAdmin (user_id === 'S-ADMIN-2022-2026-1011') → full access (Admin + Staff, any branch)
//   Admin                                              → Staff only, own branch only
require_once __DIR__ . '/../auth/guard.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/blind_index.php';

// Allow both Admin and SuperAdmin to access this page
// SuperAdmin logs in under the 'Admin' role table but has a special user_id
if (!in_array($_SESSION['role'], ['Admin'], true)) {
    header('Location: ../login/Loginpage.php');
    exit;
}

// ── Resolve caller identity ───────────────────────────────────────────────────
// SuperAdmin is identified by their fixed user_id, stored in the admin table
const SUPER_ADMIN_ID = 'S-ADMIN-2022-2026-1011';

$is_super_admin = ($_SESSION['user_id'] === SUPER_ADMIN_ID);

$db = getDBConnection();

// ── Resolve caller branch ─────────────────────────────────────────────────────
// SuperAdmin has no assigned branch (stored as "—" or empty in the DB).
// Skip the branch lookup entirely for SuperAdmin — they are unrestricted anyway.
// For regular Admins: fetch from DB once if missing from session (e.g. logged in
// before this field was added), then cache it back so subsequent loads are fast.
if (!$is_super_admin && (!isset($_SESSION['branch']) || $_SESSION['branch'] === '' || $_SESSION['branch'] === '—')) {
    $stmt_br = $db->prepare("SELECT branch FROM admin WHERE id = ? LIMIT 1");
    $stmt_br->bind_param('s', $_SESSION['id']);
    $stmt_br->execute();
    $row_br = $stmt_br->get_result()->fetch_assoc();
    $stmt_br->close();

    $raw_branch = ($row_br && !empty($row_br['branch']))
        ? (Encryption::decrypt($row_br['branch']) ?? '')
        : '';

    // Treat "—" placeholder (SuperAdmin sentinel) as empty — should never hit
    // this path for SuperAdmin, but guard anyway.
    $_SESSION['branch'] = ($raw_branch === '—') ? '' : $raw_branch;
}

// SuperAdmin: branch is irrelevant — leave as empty string (caller_can_act ignores it)
$caller_branch = $is_super_admin ? '' : ($_SESSION['branch'] ?? '');

// ── Helper: enforce branch & role permissions on a target row ────────────────
// Returns true if the caller is ALLOWED to act on a given target role+branch.
function caller_can_act(string $target_role, string $target_branch): bool {
    global $is_super_admin, $caller_branch;

    if ($is_super_admin) return true;                          // SuperAdmin: unrestricted

    if ($target_role === 'Admin') return false;                // Admin: cannot touch Admins
    // Staff only — must be same branch
    return ($target_branch === $caller_branch);
}

// ── Handle Add Staff / Admin POST ────────────────────────────────────────────
$add_error   = '';
$add_success = isset($_GET['success']) ? htmlspecialchars(trim($_GET['success'])) : '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'add_user') {

    $role      = trim($_POST['role']      ?? '');
    $full_name = trim($_POST['full_name'] ?? '');
    $username  = trim($_POST['username']  ?? '');
    $password  = trim($_POST['password']  ?? '');
    $branch    = trim($_POST['branch']    ?? '');
    $contact   = trim($_POST['contact']   ?? '');

    // ── Permission gate ───────────────────────────────────────────────────────
    if (!$is_super_admin && $role === 'Admin') {
        $add_error = 'You do not have permission to add Admin accounts.';
    } elseif (!$is_super_admin && $branch !== $caller_branch) {
        $add_error = 'You can only add staff to your own branch (' . htmlspecialchars($caller_branch) . ').';
    } elseif (!in_array($role, ['Admin', 'Staff'], true)) {
        $add_error = 'Invalid role selected.';
    } elseif ($full_name === '' || $username === '' || $password === '' || $branch === '' || $contact === '') {
        $add_error = 'All fields are required.';
    } elseif (strlen($password) < 8) {
        $add_error = 'Password must be at least 8 characters.';
    } else {
        $table     = $role === 'Admin' ? 'admin'    : 'staff';
        $id_col    = $role === 'Admin' ? 'admin_id' : 'staff_id';
        $id_prefix = $role === 'Admin' ? 'ADMIN'    : 'STAFF';

        $stmt_chk = $db->prepare("SELECT id FROM {$table} WHERE username = ? LIMIT 1");
        $stmt_chk->bind_param('s', $username);
        $stmt_chk->execute();
        $stmt_chk->store_result();

        if ($stmt_chk->num_rows > 0) {
            $add_error = 'Username already exists. Please choose a different one.';
        } else {
            $res_max     = $db->query("SELECT {$id_col} FROM {$table} ORDER BY created_at DESC LIMIT 1");
            $last_id_num = 0;
            if ($res_max && $row_max = $res_max->fetch_assoc()) {
                if (preg_match('/^[A-Z]+-(\d{4})/', $row_max[$id_col], $m)) {
                    $last_id_num = (int) $m[1];
                }
            }
            $seq        = str_pad($last_id_num + 1, 4, '0', STR_PAD_LEFT);
            $rand1      = str_pad(random_int(1000, 9999), 4, '0', STR_PAD_LEFT);
            $rand2      = str_pad(random_int(1000, 9999), 4, '0', STR_PAD_LEFT);
            $new_id_str = "{$id_prefix}-{$seq}-{$rand1}-{$rand2}";
            $uuid       = sprintf(
                '%04x%04x-%04x-%04x-%04x-%04x%04x%04x',
                mt_rand(0, 0xffff), mt_rand(0, 0xffff),
                mt_rand(0, 0xffff),
                mt_rand(0, 0x0fff) | 0x4000,
                mt_rand(0, 0x3fff) | 0x8000,
                mt_rand(0, 0xffff), mt_rand(0, 0xffff), mt_rand(0, 0xffff)
            );

            $enc_full_name   = Encryption::encrypt($full_name);
            $enc_branch      = Encryption::encrypt($branch);
            $enc_contact     = Encryption::encrypt($contact);
            $full_name_idx   = BlindIndex::of($full_name, 'full_name');
            $contact_idx     = BlindIndex::of($contact,   'contact');
            $hashed_password = password_hash($password, PASSWORD_BCRYPT);

            $sql_insert = "
                INSERT INTO {$table}
                    (id, {$id_col}, username, password,
                     full_name, full_name_idx,
                     branch,
                     contact, contact_idx)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ";

            $stmt_ins = $db->prepare($sql_insert);
            $stmt_ins->bind_param(
                'sssssssss',
                $uuid, $new_id_str, $username, $hashed_password,
                $enc_full_name, $full_name_idx,
                $enc_branch,
                $enc_contact, $contact_idx
            );

            if ($stmt_ins->execute()) {
                $qs = http_build_query(array_filter([
                    'success' => "{$role} '{$full_name}' added successfully (ID: {$new_id_str}).",
                    'branch'  => $_GET['branch'] ?? '',
                    'q'       => $_GET['q']      ?? '',
                ]));
                header('Location: ?' . $qs);
                exit;
            } else {
                $add_error = 'Database error: ' . $stmt_ins->error;
                error_log('Staff insert error: ' . $stmt_ins->error);
            }
            $stmt_ins->close();
        }
        $stmt_chk->close();
    }
}

// ── Handle Update Staff / Admin POST ─────────────────────────────────────────
$edit_error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'update_user') {

    $edit_uuid = trim($_POST['edit_uuid'] ?? '');
    $edit_role = trim($_POST['edit_role'] ?? '');
    $full_name = trim($_POST['full_name'] ?? '');
    $username  = trim($_POST['username']  ?? '');
    $password  = trim($_POST['password']  ?? '');
    $branch    = trim($_POST['branch']    ?? '');
    $contact   = trim($_POST['contact']   ?? '');

    if (!in_array($edit_role, ['Admin', 'Staff'], true) || $edit_uuid === '') {
        $edit_error = 'Invalid request.';
    } elseif (!caller_can_act($edit_role, $branch)) {
        // For branch check we also need to verify the *original* branch hasn't been spoofed
        $edit_error = $edit_role === 'Admin'
            ? 'You do not have permission to edit Admin accounts.'
            : 'You can only edit staff in your own branch (' . htmlspecialchars($caller_branch) . ').';
    } elseif ($full_name === '' || $username === '' || $branch === '' || $contact === '') {
        $edit_error = 'Full name, username, branch, and contact are required.';
    } elseif ($password !== '' && strlen($password) < 8) {
        $edit_error = 'New password must be at least 8 characters.';
    } else {
        // Double-check: load original record to prevent branch-swap attacks
        $table_chk  = $edit_role === 'Admin' ? 'admin' : 'staff';
        $stmt_orig  = $db->prepare("SELECT branch FROM {$table_chk} WHERE id = ? LIMIT 1");
        $stmt_orig->bind_param('s', $edit_uuid);
        $stmt_orig->execute();
        $orig_result = $stmt_orig->get_result()->fetch_assoc();
        $stmt_orig->close();

        $original_branch = $orig_result ? (Encryption::decrypt($orig_result['branch']) ?? '') : '';

        if (!$is_super_admin && $original_branch !== $caller_branch) {
            $edit_error = 'You can only edit staff in your own branch.';
        } else {
            $table = $edit_role === 'Admin' ? 'admin' : 'staff';

            $stmt_chk = $db->prepare("SELECT id FROM {$table} WHERE username = ? AND id != ? LIMIT 1");
            $stmt_chk->bind_param('ss', $username, $edit_uuid);
            $stmt_chk->execute();
            $stmt_chk->store_result();

            if ($stmt_chk->num_rows > 0) {
                $edit_error = 'Username already exists. Please choose a different one.';
            } else {
                $enc_full_name = Encryption::encrypt($full_name);
                $enc_branch    = Encryption::encrypt($branch);
                $enc_contact   = Encryption::encrypt($contact);
                $full_name_idx = BlindIndex::of($full_name, 'full_name');
                $contact_idx   = BlindIndex::of($contact,   'contact');

                if ($password !== '') {
                    $hashed_password = password_hash($password, PASSWORD_BCRYPT);
                    $sql_upd = "
                        UPDATE {$table}
                        SET    username       = ?,
                               password      = ?,
                               full_name     = ?,
                               full_name_idx = ?,
                               branch        = ?,
                               contact       = ?,
                               contact_idx   = ?
                        WHERE  id = ?
                    ";
                    $stmt_upd = $db->prepare($sql_upd);
                    $stmt_upd->bind_param(
                        'ssssssss',
                        $username, $hashed_password,
                        $enc_full_name, $full_name_idx,
                        $enc_branch,
                        $enc_contact, $contact_idx,
                        $edit_uuid
                    );
                } else {
                    $sql_upd = "
                        UPDATE {$table}
                        SET    username       = ?,
                               full_name     = ?,
                               full_name_idx = ?,
                               branch        = ?,
                               contact       = ?,
                               contact_idx   = ?
                        WHERE  id = ?
                    ";
                    $stmt_upd = $db->prepare($sql_upd);
                    $stmt_upd->bind_param(
                        'sssssss',
                        $username,
                        $enc_full_name, $full_name_idx,
                        $enc_branch,
                        $enc_contact, $contact_idx,
                        $edit_uuid
                    );
                }

                if ($stmt_upd->execute()) {
                    $qs = http_build_query(array_filter([
                        'success' => "{$edit_role} '{$full_name}' updated successfully.",
                        'branch'  => $_GET['branch'] ?? '',
                        'q'       => $_GET['q']      ?? '',
                    ]));
                    header('Location: ?' . $qs);
                    exit;
                } else {
                    $edit_error = 'Database error: ' . $stmt_upd->error;
                    error_log('Staff update error: ' . $stmt_upd->error);
                }
                $stmt_upd->close();
            }
            $stmt_chk->close();
        }
    }
}

// ── Handle Delete Staff / Admin POST ─────────────────────────────────────────
$delete_error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'delete_user') {

    $del_uuid = trim($_POST['del_uuid'] ?? '');
    $del_role = trim($_POST['del_role'] ?? '');

    if (!in_array($del_role, ['Admin', 'Staff'], true) || $del_uuid === '') {
        $delete_error = 'Invalid delete request.';
    } elseif ($del_uuid === $_SESSION['user_id']) {
        $delete_error = 'You cannot delete your own account.';
    } else {
        // Load original record from DB to prevent spoofed POST, and (for
        // Admin targets) pull admin_id so we can detect + block the
        // protected SuperAdmin account regardless of who is calling.
        $table_chk   = $del_role === 'Admin' ? 'admin' : 'staff';
        $select_cols = $del_role === 'Admin' ? 'branch, admin_id' : 'branch';
        $stmt_orig   = $db->prepare("SELECT {$select_cols} FROM {$table_chk} WHERE id = ? LIMIT 1");
        $stmt_orig->bind_param('s', $del_uuid);
        $stmt_orig->execute();
        $orig_result  = $stmt_orig->get_result()->fetch_assoc();
        $stmt_orig->close();

        $original_branch = $orig_result ? (Encryption::decrypt($orig_result['branch']) ?? '') : '';
        $is_target_super_admin = $del_role === 'Admin'
            && $orig_result
            && ($orig_result['admin_id'] ?? null) === SUPER_ADMIN_ID;

        if ($is_target_super_admin) {
            // Hard-blocked, independent of caller_can_act() / role — the
            // SuperAdmin account can never be deleted, by anyone.
            $delete_error = 'The SuperAdmin account cannot be deleted.';
        } elseif (!caller_can_act($del_role, $original_branch)) {
            $delete_error = $del_role === 'Admin'
                ? 'You do not have permission to delete Admin accounts.'
                : 'You can only delete staff in your own branch.';
        } else {
            $table    = $del_role === 'Admin' ? 'admin' : 'staff';
            $stmt_del = $db->prepare("DELETE FROM {$table} WHERE id = ? LIMIT 1");
            $stmt_del->bind_param('s', $del_uuid);

            if ($stmt_del->execute() && $stmt_del->affected_rows > 0) {
                $qs = http_build_query(array_filter([
                    'success' => "{$del_role} deleted successfully.",
                    'branch'  => $_GET['branch'] ?? '',
                    'q'       => $_GET['q']      ?? '',
                ]));
                header('Location: ?' . $qs);
                exit;
            } else {
                $delete_error = 'Delete failed or record not found.';
                error_log('Staff delete error: ' . $stmt_del->error);
            }
            $stmt_del->close();
        }
    }
}

// ── Handle Bulk Delete POST ───────────────────────────────────────────────────
$bulk_delete_error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'bulk_delete') {

    $raw_items    = $_POST['selected_users'] ?? [];
    $current_uuid = $_SESSION['user_id'] ?? '';

    if (empty($raw_items)) {
        $bulk_delete_error = 'No users selected for deletion.';
    } else {
        $deleted = 0;
        $skipped = 0;

        foreach ($raw_items as $item) {
            $parts = explode('|', $item, 2);
            if (count($parts) !== 2) { $skipped++; continue; }

            [$uuid, $role] = $parts;
            $uuid = trim($uuid);
            $role = trim($role);

            if (!in_array($role, ['Admin', 'Staff'], true) || $uuid === '') { $skipped++; continue; }
            if ($uuid === $current_uuid) { $skipped++; continue; } // skip self

            // Load original record from DB to enforce permissions, and (for
            // Admin targets) pull admin_id to detect the protected SuperAdmin.
            $table_chk   = $role === 'Admin' ? 'admin' : 'staff';
            $select_cols = $role === 'Admin' ? 'branch, admin_id' : 'branch';
            $stmt_orig   = $db->prepare("SELECT {$select_cols} FROM {$table_chk} WHERE id = ? LIMIT 1");
            $stmt_orig->bind_param('s', $uuid);
            $stmt_orig->execute();
            $orig_result = $stmt_orig->get_result()->fetch_assoc();
            $stmt_orig->close();

            $original_branch = $orig_result ? (Encryption::decrypt($orig_result['branch']) ?? '') : '';

            $is_target_super_admin = $role === 'Admin'
                && $orig_result
                && ($orig_result['admin_id'] ?? null) === SUPER_ADMIN_ID;

            if ($is_target_super_admin)                    { $skipped++; continue; } // never deletable
            if (!caller_can_act($role, $original_branch))  { $skipped++; continue; }

            $table    = $role === 'Admin' ? 'admin' : 'staff';
            $stmt_del = $db->prepare("DELETE FROM {$table} WHERE id = ? LIMIT 1");
            $stmt_del->bind_param('s', $uuid);
            $stmt_del->execute();
            $deleted += $stmt_del->affected_rows;
            $stmt_del->close();
        }

        $msg = "{$deleted} user(s) deleted successfully.";
        if ($skipped > 0) $msg .= " {$skipped} skipped (no permission, self, or invalid).";

        $qs = http_build_query(array_filter([
            'success' => $msg,
            'branch'  => $_GET['branch'] ?? '',
            'q'       => $_GET['q']      ?? '',
        ]));
        header('Location: ?' . $qs);
        exit;
    }
}

// ── Branch filter ─────────────────────────────────────────────────────────────
$selected_branch = trim($_GET['branch'] ?? '');
$search_raw      = trim($_GET['q']      ?? '');

// ── Branch list ───────────────────────────────────────────────────────────────
$ncr_branches = [
    'Las Piñas','Valenzuela','Caloocan South','Novaliches',
    'Mandaluyong','Parañaque','Tondo, Manila','Alabang, Muntinlupa',
    'Better Living, Parañaque City','San Miguel, Pasig City','Catmon, Malabon City'
];
$cavite_branches = [
    'Imus City, Cavite','Molino Bacoor City, Cavite',
    'Revilla Park Bacoor City, Cavite','Noveleta, Cavite',
    'Naic, Cavite','General Trias City, Cavite',
    'Kawit, Cavite','Mendez, Tagaytay','Silang, Cavite'
];
$all_branches = array_merge($ncr_branches, $cavite_branches);

// ── Fetch users — SuperAdmin sees everyone; Admin sees only their branch Staff ─
$staff_users = [];

// SuperAdmin: both tables, all branches
// Admin: staff table only, own branch
if ($is_super_admin) {
    $sql = "
        SELECT id, admin_id AS user_id, username, full_name, full_name_idx, 'Admin' AS role, branch, contact, contact_idx, profile_image
        FROM   admin
        UNION ALL
        SELECT id, staff_id AS user_id, username, full_name, full_name_idx, 'Staff' AS role, branch, contact, contact_idx, profile_image
        FROM   staff
    ";
} else {
    // Admin: only staff, branch matched after decrypt (encrypted field — filter in PHP)
    $sql = "
        SELECT id, staff_id AS user_id, username, full_name, full_name_idx, 'Staff' AS role, branch, contact, contact_idx, profile_image
        FROM   staff
    ";
}

try {
    $result   = $db->query($sql);
    $raw_rows = $result->fetch_all(MYSQLI_ASSOC);

    foreach ($raw_rows as $row) {
        $row['full_name'] = Encryption::decrypt($row['full_name']) ?? '—';
        $row['contact']   = Encryption::decrypt($row['contact'])   ?? '—';
        $row['branch']    = Encryption::decrypt($row['branch'])    ?? '—';
        $row['profile_image'] = $row['profile_image'] ?? '';

        // The SuperAdmin account is never listed on this page — not even to
        // itself — to keep it fully out of the manageable-users table.
        if ($row['role'] === 'Admin' && $row['user_id'] === SUPER_ADMIN_ID) continue;

        // Admin: enforce own-branch filter (hard server-side gate)
        if (!$is_super_admin && $row['branch'] !== $caller_branch) continue;

        // Branch dropdown filter (UI filter — on top of the hard gate)
        if ($selected_branch !== '' && $row['branch'] !== $selected_branch) continue;

        // Search filter
        if ($search_raw !== '') {
            $matchesId   = stripos($row['user_id'],   $search_raw) !== false;
            $matchesName = stripos($row['full_name'], $search_raw) !== false;
            if (!$matchesId && !$matchesName) continue;
        }

        $staff_users[] = $row;
    }

    usort($staff_users, fn($a, $b) => strcasecmp($a['full_name'], $b['full_name']));
} catch (Exception $e) {
    error_log('Staff fetch error: ' . $e->getMessage());
}

// ── Pagination ────────────────────────────────────────────────────────────────
$per_page    = 10;
$page        = max(1, (int)($_GET['page'] ?? 1));
$total_users = count($staff_users);
$total_pages = max(1, (int)ceil($total_users / $per_page));
$page        = min($page, $total_pages);
$staff_users = array_slice($staff_users, ($page - 1) * $per_page, $per_page);
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>iVAX Medical Solutions</title>
    <link rel="icon" type="image/x-icon" href="../../resources/favicon.ico">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <link rel="stylesheet" href="admin.css">
    <link rel="stylesheet" href="../mobile-optimizations.css">
</head>
<body>

    <?php include 'admin-sidebar.php'; ?>

    <div class="main-wrapper">
        <?php include 'admin-header.php'; ?>

        <div class="container-fluid px-4 py-3 overflow-y-auto" style="height: calc(100vh - 60px);">

            <!-- ── Role banner for regular Admin ─────────────────────────────── -->
            <?php if (!$is_super_admin): ?>
                <div class="alert alert-info border-0 rounded-3 py-2 px-3 mb-3 small d-flex align-items-center gap-2">
                    <i class="fa-solid fa-circle-info text-info"></i>
                    <span>
                        You are viewing staff for <strong><?= htmlspecialchars($caller_branch) ?></strong> only.
                        To manage Admin accounts or other branches, contact the Chief Operating Officer.
                    </span>
                </div>
            <?php endif; ?>

            <!-- ── Success / Error alerts ─────────────────────────────────────── -->
            <?php if ($add_success !== ''): ?>
                <div class="alert alert-success alert-dismissible fade show rounded-3 mb-3" role="alert">
                    <i class="fa-solid fa-circle-check me-2"></i><?= $add_success ?>
                    <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                </div>
            <?php endif; ?>
            <?php if ($add_error !== ''): ?>
                <div class="alert alert-danger alert-dismissible fade show rounded-3 mb-3" role="alert">
                    <i class="fa-solid fa-circle-exclamation me-2"></i><?= htmlspecialchars($add_error) ?>
                    <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                </div>
            <?php endif; ?>
            <?php if ($edit_error !== ''): ?>
                <div class="alert alert-danger alert-dismissible fade show rounded-3 mb-3" role="alert">
                    <i class="fa-solid fa-circle-exclamation me-2"></i><?= htmlspecialchars($edit_error) ?>
                    <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                </div>
            <?php endif; ?>
            <?php if ($delete_error !== ''): ?>
                <div class="alert alert-danger alert-dismissible fade show rounded-3 mb-3" role="alert">
                    <i class="fa-solid fa-circle-exclamation me-2"></i><?= htmlspecialchars($delete_error) ?>
                    <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                </div>
            <?php endif; ?>
            <?php if ($bulk_delete_error !== ''): ?>
                <div class="alert alert-danger alert-dismissible fade show rounded-3 mb-3" role="alert">
                    <i class="fa-solid fa-circle-exclamation me-2"></i><?= htmlspecialchars($bulk_delete_error) ?>
                    <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                </div>
            <?php endif; ?>

            <div class="d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-3 mb-4">

                <!-- ── Search ─────────────────────────────────────────────── -->
                <form method="get" action="" class="d-flex position-relative" style="max-width: 350px; width: 100%;">
                    <?php if ($selected_branch !== ''): ?>
                        <input type="hidden" name="branch" value="<?= htmlspecialchars($selected_branch) ?>">
                    <?php endif; ?>
                    <i class="fa-solid fa-magnifying-glass position-absolute top-50 start-0 translate-middle-y ms-3 text-muted" style="z-index:5;"></i>
                    <input type="text"
                           id="staffSearchInput"
                           name="q"
                           value="<?= htmlspecialchars($search_raw) ?>"
                           class="form-control ps-5 <?= $search_raw !== '' ? 'pe-5' : '' ?> py-2 border-secondary-subtle rounded-3"
                           placeholder="Search by ID or Name...">
                    <?php if ($search_raw !== ''): ?>
                        <a href="?<?= $selected_branch !== '' ? 'branch=' . urlencode($selected_branch) : '' ?>"
                           id="staffSearchClear"
                           title="Clear search"
                           class="position-absolute top-50 end-0 translate-middle-y me-3 text-muted"
                           style="z-index:5; line-height:0;">
                            <i class="fa-solid fa-circle-xmark"></i>
                        </a>
                    <?php endif; ?>
                </form>

                <div class="d-flex gap-2">

                    <!-- ── Add button ─────────────────────────────────────── -->
                    <button class="btn px-3"
                            type="button"
                            data-bs-toggle="modal"
                            data-bs-target="#addUserModal"
                            style="background-color:#90ee90; color:#000; border-color:#90ee90;"
                            onmouseover="this.style.setProperty('background-color','#76c976','important'); this.style.setProperty('border-color','#76c976','important');"
                            onmouseout="this.style.setProperty('background-color','#90ee90','important'); this.style.setProperty('border-color','#90ee90','important');">
                        <i class="fas fa-plus me-1"></i> Add
                    </button>

                    <!-- ── Branch Filter (SuperAdmin only — Admin is always locked to own branch) -->
                    <?php if ($is_super_admin): ?>
                    <div class="dropdown">
                        <button id="branchFilterBtn"
                                class="btn dropdown-toggle px-3 <?= $selected_branch !== '' ? 'btn-primary' : 'btn-outline-secondary bg-white text-dark border-secondary-subtle' ?>"
                                type="button"
                                data-bs-toggle="dropdown">
                            <?= $selected_branch !== '' ? htmlspecialchars($selected_branch) : 'Filter By Branch' ?>
                        </button>
                        <ul class="dropdown-menu" style="max-height: 320px; overflow-y: auto;">
                            <?php if ($selected_branch !== ''): ?>
                                <li>
                                    <a class="dropdown-item text-danger fw-semibold"
                                       href="?<?= $search_raw !== '' ? 'q=' . urlencode($search_raw) : '' ?>">
                                        <i class="fa-solid fa-xmark me-2"></i>Clear Filter
                                    </a>
                                </li>
                                <li><hr class="dropdown-divider"></li>
                            <?php endif; ?>
                            <li><span class="dropdown-item disabled text-muted fw-bold" style="font-size:.8rem; letter-spacing:.05em;">NCR</span></li>
                            <?php foreach ($ncr_branches as $b):
                                $active = ($selected_branch === $b) ? 'active' : '';
                                $qs     = 'branch=' . urlencode($b) . ($search_raw !== '' ? '&q=' . urlencode($search_raw) : '');
                            ?>
                                <li>
                                    <a class="dropdown-item <?= $active ?>" href="?<?= $qs ?>">
                                        <?= htmlspecialchars($b) ?>
                                        <?php if ($active): ?><i class="fa-solid fa-check ms-auto float-end mt-1 small"></i><?php endif; ?>
                                    </a>
                                </li>
                            <?php endforeach; ?>
                            <li><hr class="dropdown-divider my-1"></li>
                            <li><span class="dropdown-item disabled text-muted fw-bold" style="font-size:.8rem; letter-spacing:.05em;">CAVITE</span></li>
                            <?php foreach ($cavite_branches as $b):
                                $active = ($selected_branch === $b) ? 'active' : '';
                                $qs     = 'branch=' . urlencode($b) . ($search_raw !== '' ? '&q=' . urlencode($search_raw) : '');
                            ?>
                                <li>
                                    <a class="dropdown-item <?= $active ?>" href="?<?= $qs ?>">
                                        <?= htmlspecialchars($b) ?>
                                        <?php if ($active): ?><i class="fa-solid fa-check ms-auto float-end mt-1 small"></i><?php endif; ?>
                                    </a>
                                </li>
                            <?php endforeach; ?>
                        </ul>
                    </div>
                    <?php else: ?>
                        <!-- Admin: branch is locked, show as read-only pill -->
                        <span class="btn btn-outline-secondary bg-white text-dark border-secondary-subtle px-3 pe-none" style="cursor:default;">
                            <i class="fa-solid fa-map-marker-alt me-1 text-secondary"></i>
                            <?= htmlspecialchars($caller_branch) ?>
                        </span>
                    <?php endif; ?>

                    <!-- ── Bulk Actions ───────────────────────────────────── -->
                    <div class="dropdown" id="bulkActionsDropdown">
                        <button class="btn btn-outline-secondary dropdown-toggle bg-white text-dark border-secondary-subtle px-3"
                                type="button"
                                id="bulkActionsBtn"
                                data-bs-toggle="dropdown"
                                disabled>
                            Bulk Actions
                        </button>
                        <ul class="dropdown-menu">
                            <li>
                                <a class="dropdown-item text-danger" href="#" id="bulkDeleteBtn">
                                    <i class="fa-solid fa-trash me-2"></i>With Selected
                                </a>
                            </li>
                        </ul>
                    </div>
                </div>
            </div>

            <div class="card border-0 shadow-sm rounded-3 overflow-hidden">
                <div class="table-responsive">
                    <table class="table align-middle mb-0 custom-staff-table">
                        <thead>
                            <tr>
                                <th scope="col" class="py-3 px-4" style="width: 44px;">
                                    <input class="form-check-input" type="checkbox" id="selectAllCheckbox" title="Select all">
                                </th>
                                <th scope="col" class="text-secondary fw-semibold py-3 px-2">ID</th>
                                <th scope="col" class="text-secondary fw-semibold py-3">Full Name</th>
                                <th scope="col" class="text-secondary fw-semibold py-3">Role</th>
                                <th scope="col" class="text-secondary fw-semibold py-3">Branches</th>
                                <th scope="col" class="text-secondary fw-semibold py-3">Contact</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if (empty($staff_users)): ?>
                                <tr>
                                    <td colspan="7" class="p-0">
                                        <div class="d-flex flex-column justify-content-center align-items-center text-muted"
                                             style="height: 180px;">
                                            <i class="fa-solid fa-users-slash fa-2x mb-2"></i>
                                            <?php if ($search_raw !== ''): ?>
                                                No results for <strong><?= htmlspecialchars($search_raw) ?></strong>.
                                            <?php elseif ($selected_branch !== ''): ?>
                                                No user found for <strong><?= htmlspecialchars($selected_branch) ?></strong>.
                                            <?php else: ?>
                                                No user records found.
                                            <?php endif; ?>
                                        </div>
                                    </td>
                                </tr>
                            <?php else: ?>
                                <?php foreach ($staff_users as $staff):
                                    // Determine if the current caller can act on this specific row
                                    $can_act = caller_can_act($staff['role'], $staff['branch']);
                                ?>
                                    <tr class="staff-row">
                                        <td class="px-4">
                                            <?php if ($can_act && $staff['id'] !== ($_SESSION['user_id'] ?? '')): ?>
                                                <input class="form-check-input row-checkbox"
                                                       type="checkbox"
                                                       value="<?= htmlspecialchars($staff['id']) ?>|<?= htmlspecialchars($staff['role']) ?>"
                                                       aria-label="Select <?= htmlspecialchars($staff['full_name']) ?>">
                                            <?php else: ?>
                                                <!-- Locked: no checkbox for rows this user cannot delete -->
                                                <i class="fa-solid fa-lock text-muted small" title="No permission"></i>
                                            <?php endif; ?>
                                        </td>
                                        <td class="fw-medium px-2"><?= htmlspecialchars($staff['user_id']) ?></td>
                                        <td class="fw-medium text-dark"><?= htmlspecialchars($staff['full_name']) ?></td>
                                        <td>
                                            <?php if ($staff['role'] === 'Admin'): ?>
                                                <span class="badge bg-primary-subtle text-primary border border-primary-subtle">
                                                    <i class="fa-solid fa-user-shield fa-xs me-1"></i>Admin
                                                </span>
                                            <?php else: ?>
                                                <span class="badge bg-secondary-subtle text-secondary border border-secondary-subtle">
                                                    <i class="fa-solid fa-user-nurse fa-xs me-1"></i>Staff
                                                </span>
                                            <?php endif; ?>
                                        </td>
                                        <td class="text-wrap" style="max-width: 200px;"><?= htmlspecialchars($staff['branch']) ?></td>
                                        <td><?= htmlspecialchars($staff['contact']) ?></td>
                                        <td>
                                            <div class="d-flex justify-content-center gap-3 fs-5 text-secondary">

                                                <!-- View — always visible -->
                                                <a href="#"
                                                   class="text-secondary link-dark dynamic-view-btn"
                                                   title="View"
                                                   data-bs-toggle="modal"
                                                   data-bs-target="#viewStaffModal"
                                                   data-id="<?= htmlspecialchars($staff['user_id']) ?>"
                                                   data-name="<?= htmlspecialchars($staff['full_name']) ?>"
                                                   data-role="<?= htmlspecialchars($staff['role']) ?>"
                                                   data-branches="<?= htmlspecialchars($staff['branch']) ?>"
                                                   data-contact="<?= htmlspecialchars($staff['contact']) ?>"
                                                   data-avatar="<?= htmlspecialchars($staff['profile_image']) ?>">
                                                    <i class="fa-regular fa-eye"></i>
                                                </a>

                                                <?php if ($can_act): ?>
                                                    <!-- Edit -->
                                                    <a href="#"
                                                       class="text-secondary link-dark dynamic-edit-btn"
                                                       title="Edit"
                                                       data-bs-toggle="modal"
                                                       data-bs-target="#editUserModal"
                                                       data-uuid="<?= htmlspecialchars($staff['id']) ?>"
                                                       data-role="<?= htmlspecialchars($staff['role']) ?>"
                                                       data-name="<?= htmlspecialchars($staff['full_name']) ?>"
                                                       data-username="<?= htmlspecialchars($staff['username']) ?>"
                                                       data-branch="<?= htmlspecialchars($staff['branch']) ?>"
                                                       data-contact="<?= htmlspecialchars($staff['contact']) ?>">
                                                        <i class="fa-regular fa-pen-to-square"></i>
                                                    </a>
                                                    <!-- Delete -->
                                                    <a href="#"
                                                       class="text-danger dynamic-delete-btn"
                                                       title="Delete"
                                                       data-bs-toggle="modal"
                                                       data-bs-target="#deleteUserModal"
                                                       data-uuid="<?= htmlspecialchars($staff['id']) ?>"
                                                       data-role="<?= htmlspecialchars($staff['role']) ?>"
                                                       data-name="<?= htmlspecialchars($staff['full_name']) ?>">
                                                        <i class="fa-regular fa-trash-can"></i>
                                                    </a>
                                                <?php else: ?>
                                                    <!-- No permission: show locked icons -->
                                                    <span class="text-muted" title="No permission to edit">
                                                        <i class="fa-regular fa-pen-to-square opacity-25"></i>
                                                    </span>
                                                    <span class="text-muted" title="No permission to delete">
                                                        <i class="fa-regular fa-trash-can opacity-25"></i>
                                                    </span>
                                                <?php endif; ?>
                                            </div>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>

                <?php if ($total_pages > 1): ?>
                <div class="d-flex flex-column align-items-center gap-2 py-3">
                    <span class="text-muted small" style="margin:auto;">
                        Showing <?= number_format(($page - 1) * $per_page + 1) ?>–<?= number_format(min($page * $per_page, $total_users)) ?>
                        of <?= number_format($total_users) ?> users
                    </span>
                    <ul class="pagination pagination-sm mb-0">
                        <?php
                        $qp = array_filter(['branch' => $selected_branch, 'q' => $search_raw]);
                        function pageUrl(int $p, array $qp): string {
                            return '?' . http_build_query(array_merge($qp, ['page' => $p]));
                        }
                        ?>
                        <li class="page-item <?= $page <= 1 ? 'disabled' : '' ?>">
                            <a class="page-link rounded-start-3" href="<?= pageUrl($page - 1, $qp) ?>" aria-label="Previous">
                                <i class="fa-solid fa-chevron-left fa-xs"></i>
                            </a>
                        </li>
                        <?php
                        $window = 2;
                        $start  = max(1, $page - $window);
                        $end    = min($total_pages, $page + $window);
                        if ($start > 1): ?>
                            <li class="page-item"><a class="page-link" href="<?= pageUrl(1, $qp) ?>">1</a></li>
                            <?php if ($start > 2): ?><li class="page-item disabled"><span class="page-link">…</span></li><?php endif; ?>
                        <?php endif; ?>
                        <?php for ($i = $start; $i <= $end; $i++): ?>
                            <li class="page-item <?= $i === $page ? 'active' : '' ?>">
                                <a class="page-link" href="<?= pageUrl($i, $qp) ?>"><?= $i ?></a>
                            </li>
                        <?php endfor; ?>
                        <?php if ($end < $total_pages): ?>
                            <?php if ($end < $total_pages - 1): ?><li class="page-item disabled"><span class="page-link">…</span></li><?php endif; ?>
                            <li class="page-item"><a class="page-link" href="<?= pageUrl($total_pages, $qp) ?>"><?= $total_pages ?></a></li>
                        <?php endif; ?>
                        <li class="page-item <?= $page >= $total_pages ? 'disabled' : '' ?>">
                            <a class="page-link rounded-end-3" href="<?= pageUrl($page + 1, $qp) ?>" aria-label="Next">
                                <i class="fa-solid fa-chevron-right fa-xs"></i>
                            </a>
                        </li>
                    </ul>
                </div>
                <?php endif; ?>
            </div>
        </div>
    </div>

    <!-- ════════════════════════════════════════════════════════════════════════
         Add Staff / Admin Modal
    ═══════════════════════════════════════════════════════════════════════════ -->
    <div class="modal fade" id="addUserModal" tabindex="-1" aria-labelledby="addUserModalLabel" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered modal-lg">
            <div class="modal-content border-0 shadow rounded-4">

                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark" id="addUserModalLabel">
                        <i class="fa-solid fa-user-plus me-2 text-success"></i>Add New User
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>

                <form method="post" action="" novalidate id="addUserForm">
                    <input type="hidden" name="action" value="add_user">

                    <div class="modal-body px-4 py-4">

                        <!-- Role selector: SuperAdmin sees both options; Admin sees Staff only -->
                        <div class="mb-4">
                            <label class="text-secondary small fw-semibold text-uppercase d-block mb-2">Role</label>
                            <?php if ($is_super_admin): ?>
                                <div class="d-flex gap-3">
                                    <div class="form-check form-check-inline">
                                        <input class="form-check-input" type="radio" name="role" id="roleStaff" value="Staff" checked>
                                        <label class="form-check-label fw-medium" for="roleStaff">
                                            <i class="fa-solid fa-user-nurse me-1 text-secondary"></i>Staff
                                        </label>
                                    </div>
                                    <div class="form-check form-check-inline">
                                        <input class="form-check-input" type="radio" name="role" id="roleAdmin" value="Admin">
                                        <label class="form-check-label fw-medium" for="roleAdmin">
                                            <i class="fa-solid fa-user-shield me-1 text-secondary"></i>Admin
                                        </label>
                                    </div>
                                </div>
                            <?php else: ?>
                                <!-- Admin: locked to Staff role -->
                                <input type="hidden" name="role" value="Staff">
                                <div class="d-inline-flex align-items-center gap-2 px-3 py-2 rounded-3 border bg-light text-dark fw-medium small">
                                    <i class="fa-solid fa-user-nurse text-secondary"></i>Staff
                                    <span class="text-muted ms-1" style="font-size:.75rem;">
                                        <i class="fa-solid fa-lock fa-xs me-1"></i>Admins can only add Staff
                                    </span>
                                </div>
                            <?php endif; ?>
                        </div>

                        <div class="row g-3">
                            <!-- Full Name -->
                            <div class="col-md-6">
                                <label for="add_full_name" class="form-label fw-medium text-dark">
                                    Full Name <span class="text-danger">*</span>
                                    <span class="badge bg-success-subtle text-success ms-1 small" style="font-size:.7rem;">
                                        <i class="fa-solid fa-lock fa-xs me-1"></i>Encrypted
                                    </span>
                                </label>
                                <input type="text"
                                       class="form-control rounded-3"
                                       id="add_full_name"
                                       name="full_name"
                                       placeholder="e.g. Juan Dela Cruz"
                                       required maxlength="150"
                                       value="<?= isset($_POST['full_name']) && $add_error ? htmlspecialchars($_POST['full_name']) : '' ?>">
                                <div class="invalid-feedback">Full name is required.</div>
                            </div>

                            <!-- Username -->
                            <div class="col-md-6">
                                <label for="add_username" class="form-label fw-medium text-dark">
                                    Username <span class="text-danger">*</span>
                                </label>
                                <input type="text"
                                       class="form-control rounded-3"
                                       id="add_username"
                                       name="username"
                                       list="usernameSuggestions"
                                       placeholder="e.g. juan01"
                                       required maxlength="50" autocomplete="off"
                                       value="<?= isset($_POST['username']) && $add_error ? htmlspecialchars($_POST['username']) : '' ?>">
                                <datalist id="usernameSuggestions"></datalist>
                                <div class="invalid-feedback">Username is required.</div>
                                <div class="form-text text-muted" id="usernameSuggestHint" style="display:none;">
                                    <i class="fa-solid fa-wand-magic-sparkles fa-xs me-1"></i>Suggestions based on name — click to pick one.
                                </div>
                            </div>

                            <!-- Password -->
                            <div class="col-md-6">
                                <label for="add_password" class="form-label fw-medium text-dark">
                                    Password <span class="text-danger">*</span>
                                    <span class="text-muted small">(min. 8 characters)</span>
                                </label>
                                <div class="input-group">
                                    <input type="password"
                                           class="form-control rounded-start-3"
                                           id="add_password" name="password"
                                           placeholder="••••••••"
                                           required minlength="8" autocomplete="new-password">
                                    <button class="btn btn-outline-secondary rounded-end-3" type="button"
                                            id="toggleAddPassword" title="Show/hide password">
                                        <i class="fa-regular fa-eye" id="toggleAddPasswordIcon"></i>
                                    </button>
                                </div>
                                <div class="invalid-feedback">Password must be at least 8 characters.</div>
                            </div>

                            <!-- Contact -->
                            <div class="col-md-6">
                                <label for="add_contact_display" class="form-label fw-medium text-dark">
                                    Contact Number <span class="text-danger">*</span>
                                    <span class="badge bg-success-subtle text-success ms-1 small" style="font-size:.7rem;">
                                        <i class="fa-solid fa-lock fa-xs me-1"></i>Encrypted
                                    </span>
                                </label>
                                <div class="input-group">
                                    <span class="input-group-text bg-light border-secondary-subtle fw-medium text-dark rounded-start-3"
                                          style="letter-spacing:.03em;">+63 9</span>
                                    <input type="text"
                                           class="form-control rounded-end-3"
                                           id="add_contact_display"
                                           placeholder="XX XXX XXXX"
                                           maxlength="11" autocomplete="tel"
                                           inputmode="numeric" required aria-required="true">
                                </div>
                                <div class="invalid-feedback" id="contact_feedback">Please enter a complete 9-digit mobile number.</div>
                                <input type="hidden" id="add_contact" name="contact"
                                       value="<?= isset($_POST['contact']) && $add_error ? htmlspecialchars($_POST['contact']) : '' ?>">
                            </div>

                            <!-- Branch -->
                            <div class="col-12">
                                <label for="add_branch" class="form-label fw-medium text-dark">
                                    Assigned Branch <span class="text-danger">*</span>
                                    <span class="badge bg-success-subtle text-success ms-1 small" style="font-size:.7rem;">
                                        <i class="fa-solid fa-lock fa-xs me-1"></i>Encrypted
                                    </span>
                                </label>

                                <?php if ($is_super_admin): ?>
                                    <!-- SuperAdmin: free branch selection -->
                                    <select class="form-select rounded-3" id="add_branch" name="branch" required>
                                        <option value="" disabled selected>— Select a branch —</option>
                                        <optgroup label="NCR">
                                            <?php foreach ($ncr_branches as $b): ?>
                                                <option value="<?= htmlspecialchars($b) ?>"
                                                    <?= (isset($_POST['branch']) && $_POST['branch'] === $b && $add_error) ? 'selected' : '' ?>>
                                                    <?= htmlspecialchars($b) ?>
                                                </option>
                                            <?php endforeach; ?>
                                        </optgroup>
                                        <optgroup label="CAVITE">
                                            <?php foreach ($cavite_branches as $b): ?>
                                                <option value="<?= htmlspecialchars($b) ?>"
                                                    <?= (isset($_POST['branch']) && $_POST['branch'] === $b && $add_error) ? 'selected' : '' ?>>
                                                    <?= htmlspecialchars($b) ?>
                                                </option>
                                            <?php endforeach; ?>
                                        </optgroup>
                                    </select>
                                <?php else: ?>
                                    <!-- Admin: locked to own branch -->
                                    <input type="hidden" name="branch" value="<?= htmlspecialchars($caller_branch) ?>">
                                    <input type="text"
                                           class="form-control rounded-3 bg-light"
                                           value="<?= htmlspecialchars($caller_branch) ?>"
                                           readonly
                                           tabindex="-1">
                                    <div class="form-text text-muted">
                                        <i class="fa-solid fa-lock fa-xs me-1"></i>Staff can only be added to your assigned branch.
                                    </div>
                                <?php endif; ?>
                                <div class="invalid-feedback">Please select an assigned branch.</div>
                            </div>
                        </div>

                        <div class="alert alert-light border mt-4 mb-0 rounded-3 py-2 px-3 small text-muted">
                            <i class="fa-solid fa-shield-halved me-1 text-success"></i>
                            Fields marked <span class="badge bg-success-subtle text-success"><i class="fa-solid fa-lock fa-xs me-1"></i>Encrypted</span>
                            are stored as AES-256-GCM ciphertext. Passwords are hashed with bcrypt.
                        </div>
                    </div>

                    <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                        <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                        <button type="submit" class="btn btn-success rounded-3 px-4 py-2 fw-medium" id="addStaffSubmitBtn">
                            <i class="fa-solid fa-user-plus me-1"></i>Add User
                        </button>
                    </div>
                </form>

            </div>
        </div>
    </div>
    <!-- /Add Modal -->

    <!-- ════════════════════════════════════════════════════════════════════════
         Edit Staff / Admin Modal
    ═══════════════════════════════════════════════════════════════════════════ -->
    <div class="modal fade" id="editUserModal" tabindex="-1" aria-labelledby="editUserModalLabel" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered modal-lg">
            <div class="modal-content border-0 shadow rounded-4">

                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark" id="editUserModalLabel">
                        <i class="fa-solid fa-user-pen me-2 text-primary"></i>Edit User
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>

                <form method="post" action="" novalidate id="editStaffForm">
                    <input type="hidden" name="action"    value="update_user">
                    <input type="hidden" name="edit_uuid" id="edit_uuid" value="">
                    <input type="hidden" name="edit_role" id="edit_role" value="">

                    <div class="modal-body px-4 py-4">

                        <!-- Role display (read-only) -->
                        <div class="mb-4">
                            <label class="text-secondary small fw-semibold text-uppercase d-block mb-2">Role</label>
                            <div id="editRoleBadge" class="d-inline-flex align-items-center gap-2 px-3 py-2 rounded-3 border bg-light text-dark fw-medium small"></div>
                            <div class="form-text text-muted mt-1">
                                <i class="fa-solid fa-circle-info fa-xs me-1"></i>Role cannot be changed here. To reassign, delete and re-add the user.
                            </div>
                        </div>

                        <div class="row g-3">
                            <!-- Full Name -->
                            <div class="col-md-6">
                                <label for="edit_full_name" class="form-label fw-medium text-dark">
                                    Full Name <span class="text-danger">*</span>
                                    <span class="badge bg-success-subtle text-success ms-1 small" style="font-size:.7rem;">
                                        <i class="fa-solid fa-lock fa-xs me-1"></i>Encrypted
                                    </span>
                                </label>
                                <input type="text" class="form-control rounded-3" id="edit_full_name" name="full_name"
                                       placeholder="e.g. Juan Dela Cruz" required maxlength="150"
                                       value="<?= isset($_POST['full_name']) && $edit_error ? htmlspecialchars($_POST['full_name']) : '' ?>">
                                <div class="invalid-feedback">Full name is required.</div>
                            </div>

                            <!-- Username -->
                            <div class="col-md-6">
                                <label for="edit_username" class="form-label fw-medium text-dark">
                                    Username <span class="text-danger">*</span>
                                </label>
                                <input type="text" class="form-control rounded-3" id="edit_username" name="username"
                                       placeholder="e.g. juan01" required maxlength="50" autocomplete="off"
                                       value="<?= isset($_POST['username']) && $edit_error ? htmlspecialchars($_POST['username']) : '' ?>">
                                <div class="invalid-feedback">Username is required.</div>
                            </div>

                            <!-- New Password (optional) -->
                            <div class="col-md-6">
                                <label for="edit_password" class="form-label fw-medium text-dark">
                                    New Password <span class="text-muted small">(leave blank to keep current)</span>
                                </label>
                                <div class="input-group">
                                    <input type="password" class="form-control rounded-start-3" id="edit_password" name="password"
                                           placeholder="••••••••" minlength="8" autocomplete="new-password">
                                    <button class="btn btn-outline-secondary rounded-end-3" type="button"
                                            id="toggleEditPassword" title="Show/hide password">
                                        <i class="fa-regular fa-eye" id="toggleEditPasswordIcon"></i>
                                    </button>
                                </div>
                                <div class="invalid-feedback">New password must be at least 8 characters.</div>
                            </div>

                            <!-- Contact -->
                            <div class="col-md-6">
                                <label for="edit_contact_display" class="form-label fw-medium text-dark">
                                    Contact Number <span class="text-danger">*</span>
                                    <span class="badge bg-success-subtle text-success ms-1 small" style="font-size:.7rem;">
                                        <i class="fa-solid fa-lock fa-xs me-1"></i>Encrypted
                                    </span>
                                </label>
                                <div class="input-group">
                                    <span class="input-group-text bg-light border-secondary-subtle fw-medium text-dark rounded-start-3"
                                          style="letter-spacing:.03em;">+63 9</span>
                                    <input type="text" class="form-control rounded-end-3" id="edit_contact_display"
                                           placeholder="XX XXX XXXX" maxlength="11" autocomplete="tel"
                                           inputmode="numeric" required aria-required="true">
                                </div>
                                <div class="invalid-feedback" id="edit_contact_feedback">Please enter a complete 9-digit mobile number.</div>
                                <input type="hidden" id="edit_contact" name="contact"
                                       value="<?= isset($_POST['contact']) && $edit_error ? htmlspecialchars($_POST['contact']) : '' ?>">
                            </div>

                            <!-- Branch -->
                            <div class="col-12">
                                <label for="edit_branch" class="form-label fw-medium text-dark">
                                    Assigned Branch <span class="text-danger">*</span>
                                    <span class="badge bg-success-subtle text-success ms-1 small" style="font-size:.7rem;">
                                        <i class="fa-solid fa-lock fa-xs me-1"></i>Encrypted
                                    </span>
                                </label>

                                <?php if ($is_super_admin): ?>
                                    <!-- SuperAdmin: free branch selection -->
                                    <select class="form-select rounded-3" id="edit_branch" name="branch" required>
                                        <option value="" disabled>— Select a branch —</option>
                                        <optgroup label="NCR">
                                            <?php foreach ($ncr_branches as $b): ?>
                                                <option value="<?= htmlspecialchars($b) ?>"><?= htmlspecialchars($b) ?></option>
                                            <?php endforeach; ?>
                                        </optgroup>
                                        <optgroup label="CAVITE">
                                            <?php foreach ($cavite_branches as $b): ?>
                                                <option value="<?= htmlspecialchars($b) ?>"><?= htmlspecialchars($b) ?></option>
                                            <?php endforeach; ?>
                                        </optgroup>
                                    </select>
                                <?php else: ?>
                                    <!-- Admin: branch locked to their own -->
                                    <input type="hidden" name="branch" value="<?= htmlspecialchars($caller_branch) ?>">
                                    <input type="text" class="form-control rounded-3 bg-light"
                                           value="<?= htmlspecialchars($caller_branch) ?>" readonly tabindex="-1">
                                    <div class="form-text text-muted">
                                        <i class="fa-solid fa-lock fa-xs me-1"></i>Branch is locked to your assigned branch.
                                    </div>
                                <?php endif; ?>
                                <div class="invalid-feedback">Please select an assigned branch.</div>
                            </div>
                        </div>

                        <div class="alert alert-light border mt-4 mb-0 rounded-3 py-2 px-3 small text-muted">
                            <i class="fa-solid fa-shield-halved me-1 text-success"></i>
                            Fields marked <span class="badge bg-success-subtle text-success"><i class="fa-solid fa-lock fa-xs me-1"></i>Encrypted</span>
                            are stored as AES-256-GCM ciphertext. Passwords are hashed with bcrypt.
                        </div>
                    </div>

                    <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                        <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                        <button type="submit" class="btn btn-primary rounded-3 px-4 py-2 fw-medium" id="editStaffSubmitBtn">
                            <i class="fa-solid fa-floppy-disk me-1"></i>Save Changes
                        </button>
                    </div>
                </form>

            </div>
        </div>
    </div>
    <!-- /Edit Modal -->

    <!-- View Modal -->
    <div class="modal fade" id="viewStaffModal" tabindex="-1" aria-labelledby="viewStaffModalLabel" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content border-0 shadow rounded-4">
                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark" id="viewStaffModalLabel">Details</h5>
                    <button type="button" class="btn-close fs-7" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <div class="modal-body px-4 py-4">
                    <div class="text-center mb-4">
                        <div class="d-inline-flex align-items-center justify-content-center bg-body-secondary rounded-circle mb-3 overflow-hidden"
                             style="width: 70px; height: 70px;" id="modal-avatar-wrapper"></div>
                        <h4 class="fw-bold mb-1 text-dark" id="modal-staff-name">—</h4>
                        <p class="text-muted small mb-2" id="modal-staff-role">—</p>
                    </div>
                    <hr class="text-black-50 my-3">
                    <div class="row g-3">
                        <div class="col-12">
                            <label class="text-secondary small fw-semibold text-uppercase d-block mb-1">ID</label>
                            <div class="p-2 bg-light rounded-3 font-monospace text-dark border" id="modal-staff-id">—</div>
                        </div>
                        <div class="col-6">
                            <label class="text-secondary small fw-semibold text-uppercase d-block mb-1">Assigned Branch</label>
                            <span class="text-dark fw-medium d-block" id="modal-staff-branch">—</span>
                        </div>
                        <div class="col-6">
                            <label class="text-secondary small fw-semibold text-uppercase d-block mb-1">Contact Number</label>
                            <span class="text-dark fw-medium d-block" id="modal-staff-contact">—</span>
                        </div>
                    </div>
                </div>
                <div class="modal-footer border-top-0 px-4 pb-4 pt-0">
                    <button type="button" class="btn btn-secondary w-100 rounded-3 py-2 fw-medium" data-bs-dismiss="modal">Close Profile</button>
                </div>
            </div>
        </div>
    </div>

    <!-- Delete Confirmation Modal -->
    <div class="modal fade" id="deleteUserModal" tabindex="-1" aria-labelledby="deleteUserModalLabel" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content border-0 shadow rounded-4">
                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark" id="deleteUserModalLabel">
                        <i class="fa-solid fa-triangle-exclamation me-2 text-danger"></i>Confirm Delete
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <form method="post" action="" id="deleteUserForm">
                    <input type="hidden" name="action"   value="delete_user">
                    <input type="hidden" name="del_uuid" id="del_uuid" value="">
                    <input type="hidden" name="del_role" id="del_role" value="">
                    <div class="modal-body px-4 py-4 text-center">
                        <div class="d-inline-flex align-items-center justify-content-center bg-danger bg-opacity-10 rounded-circle mb-3"
                             style="width: 64px; height: 64px;">
                            <i class="fa-solid fa-user-minus fa-xl text-danger"></i>
                        </div>
                        <p class="text-dark mb-1">You are about to permanently delete:</p>
                        <p class="fw-bold text-dark fs-5 mb-1" id="del_display_name">—</p>
                        <p class="text-muted small mb-3" id="del_display_role">—</p>
                        <div class="alert alert-warning border-0 rounded-3 py-2 px-3 small text-start mb-0">
                            <i class="fa-solid fa-circle-exclamation me-1"></i>
                            This action is <strong>irreversible</strong>. The user will immediately lose all access.
                        </div>
                    </div>
                    <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                        <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                        <button type="submit" class="btn btn-danger rounded-3 px-4 py-2 fw-medium" id="deleteConfirmBtn">
                            <i class="fa-solid fa-trash me-1"></i>Yes, Delete
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <!-- Bulk Delete Modal -->
    <div class="modal fade" id="bulkDeleteModal" tabindex="-1" aria-labelledby="bulkDeleteModalLabel" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content border-0 shadow rounded-4">
                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark" id="bulkDeleteModalLabel">
                        <i class="fa-solid fa-triangle-exclamation me-2 text-danger"></i>Confirm Bulk Delete
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                </div>
                <form method="post" action="" id="bulkDeleteForm">
                    <input type="hidden" name="action" value="bulk_delete">
                    <div id="bulkDeleteHiddenFields"></div>
                    <div class="modal-body px-4 py-4 text-center">
                        <div class="d-inline-flex align-items-center justify-content-center bg-danger bg-opacity-10 rounded-circle mb-3"
                             style="width: 64px; height: 64px;">
                            <i class="fa-solid fa-users-slash fa-xl text-danger"></i>
                        </div>
                        <p class="text-dark mb-1">You are about to permanently delete</p>
                        <p class="fw-bold text-dark fs-4 mb-1"><span id="bulkDeleteCount">0</span> user(s)</p>
                        <p class="text-muted small mb-3">Selected users will lose access immediately.</p>
                        <div class="text-start border rounded-3 bg-light px-3 py-2 mb-3"
                             style="max-height: 140px; overflow-y: auto;">
                            <ul class="mb-0 ps-3 small text-dark" id="bulkDeleteNameList"></ul>
                        </div>
                        <div class="alert alert-warning border-0 rounded-3 py-2 px-3 small text-start mb-0">
                            <i class="fa-solid fa-circle-exclamation me-1"></i>
                            This action is <strong>irreversible</strong>. The selected users will immediately lose all access.
                        </div>
                    </div>
                    <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                        <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                        <button type="submit" class="btn btn-danger rounded-3 px-4 py-2 fw-medium" id="bulkDeleteConfirmBtn">
                            <i class="fa-solid fa-trash me-1"></i>Yes, Delete All
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <script>
    // ── Prevent bfcache from restoring stale DOM
    window.addEventListener('pageshow', function (e) {
        if (e.persisted) window.location.replace(window.location.href);
    });

    document.addEventListener('DOMContentLoaded', function () {

        // ══════════════════════════════════════════════════════════════════════
        // SHARED HELPERS
        // ══════════════════════════════════════════════════════════════════════
        function formatContactDisplay(raw) {
            const digits = raw.replace(/\D/g, '').slice(0, 9);
            let out = '';
            for (let i = 0; i < digits.length; i++) {
                if (i === 2 || i === 5) out += ' ';
                out += digits[i];
            }
            return out;
        }

        function makeContactHandlers(displayEl, hiddenEl) {
            if (!displayEl || !hiddenEl) return;
            function sync() {
                const digits = displayEl.value.replace(/\D/g, '').slice(0, 9);
                hiddenEl.value = digits.length === 9
                    ? '+63 9' + digits.slice(0,2) + ' ' + digits.slice(2,5) + ' ' + digits.slice(5)
                    : '';
            }
            displayEl.addEventListener('input', function () {
                const sel    = this.selectionStart;
                const before = this.value.slice(0, sel).replace(/\D/g, '').length;
                this.value   = formatContactDisplay(this.value.replace(/\D/g, ''));
                let digitsSeen = 0, newPos = 0;
                for (let i = 0; i < this.value.length; i++) {
                    if (/\d/.test(this.value[i])) digitsSeen++;
                    if (digitsSeen === before) { newPos = i + 1; break; }
                }
                this.setSelectionRange(newPos, newPos);
                sync();
            });
            displayEl.addEventListener('keydown', function (e) {
                const allowed = ['Backspace','Delete','ArrowLeft','ArrowRight','Tab','Home','End'];
                if (!allowed.includes(e.key) && !/^\d$/.test(e.key)) e.preventDefault();
            });
            displayEl.addEventListener('paste', function (e) {
                e.preventDefault();
                const pasted = (e.clipboardData || window.clipboardData).getData('text');
                const digits = pasted.replace(/^\+63\s*9|^09|^9/, '').replace(/\D/g, '').slice(0, 9);
                this.value   = formatContactDisplay(digits);
                sync();
            });
            displayEl.addEventListener('blur', sync);
            return sync;
        }

        function makePasswordToggle(btnId, inputId, iconId) {
            const btn  = document.getElementById(btnId);
            const inp  = document.getElementById(inputId);
            const icon = document.getElementById(iconId);
            if (!btn || !inp) return;
            btn.addEventListener('click', function () {
                const isPassword = inp.type === 'password';
                inp.type = isPassword ? 'text' : 'password';
                icon.classList.toggle('fa-eye',       !isPassword);
                icon.classList.toggle('fa-eye-slash',  isPassword);
            });
        }

        function makeFormValidator(formId, submitBtnId, contactDisplayId, contactHiddenId, syncFn) {
            const form      = document.getElementById(formId);
            const submitBtn = document.getElementById(submitBtnId);
            const contactD  = document.getElementById(contactDisplayId);
            const contactH  = document.getElementById(contactHiddenId);
            if (!form) return;
            form.addEventListener('submit', function (e) {
                if (syncFn) syncFn();
                let hasError = false;
                form.querySelectorAll('[required]').forEach(function (el) {
                    if (el.id === contactDisplayId) return;
                    const empty    = el.tagName === 'SELECT' ? el.value === '' : el.value.trim() === '';
                    const tooShort = (el.id === 'add_password' || el.id === 'edit_password')
                        && el.value.length > 0 && el.value.length < 8;
                    if (empty || tooShort) { el.classList.add('is-invalid'); hasError = true; }
                    else                   { el.classList.remove('is-invalid'); }
                });
                const pwInput = form.querySelector('[name="password"]');
                if (pwInput && !pwInput.hasAttribute('required') && pwInput.value.length > 0 && pwInput.value.length < 8) {
                    pwInput.classList.add('is-invalid');
                    hasError = true;
                }
                if (!contactH || !contactH.value) {
                    if (contactD) contactD.classList.add('is-invalid');
                    hasError = true;
                } else {
                    if (contactD) contactD.classList.remove('is-invalid');
                }
                if (hasError) {
                    e.preventDefault();
                    const first = form.querySelector('.is-invalid');
                    if (first) first.focus();
                    return;
                }
                if (submitBtn) {
                    submitBtn.disabled  = true;
                    submitBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span>Saving…';
                }
            });
            form.querySelectorAll('[required], [minlength]').forEach(function (el) {
                el.addEventListener('input',  function () { this.classList.remove('is-invalid'); });
                el.addEventListener('change', function () { this.classList.remove('is-invalid'); });
            });
        }

        // ══════════════════════════════════════════════════════════════════════
        // VIEW MODAL
        // ══════════════════════════════════════════════════════════════════════
        const viewModal = document.getElementById('viewStaffModal');
        if (viewModal) {
            viewModal.addEventListener('show.bs.modal', function (event) {
                const btn    = event.relatedTarget;
                const avatar = btn.getAttribute('data-avatar') ?? '';
                viewModal.querySelector('#modal-staff-name').textContent    = btn.getAttribute('data-name');
                viewModal.querySelector('#modal-staff-role').textContent    = btn.getAttribute('data-role');
                viewModal.querySelector('#modal-staff-id').textContent      = btn.getAttribute('data-id');
                viewModal.querySelector('#modal-staff-branch').textContent  = btn.getAttribute('data-branches');
                viewModal.querySelector('#modal-staff-contact').textContent = btn.getAttribute('data-contact');
                const wrapper = viewModal.querySelector('#modal-avatar-wrapper');
                if (avatar) {
                    const imgUrl = '/Ivax_Medical_Solution/' + avatar;
                    wrapper.innerHTML = `<img src="${imgUrl}" alt="Profile"
                        style="width:100%; height:100%; object-fit:cover;"
                        onerror="this.parentElement.innerHTML='<i class=\\'fa-solid fa-user-tie fs-2 text-secondary\\'></i>'">`;
                } else {
                    wrapper.innerHTML = '<i class="fa-solid fa-user-tie fs-2 text-secondary"></i>';
                }
            });
        }

        // ══════════════════════════════════════════════════════════════════════
        // EDIT MODAL
        // ══════════════════════════════════════════════════════════════════════
        const editModal = document.getElementById('editUserModal');
        if (editModal) {
            editModal.addEventListener('show.bs.modal', function (event) {
                const btn     = event.relatedTarget;
                const uuid    = btn.getAttribute('data-uuid');
                const role    = btn.getAttribute('data-role');
                const name    = btn.getAttribute('data-name');
                const uname   = btn.getAttribute('data-username');
                const branch  = btn.getAttribute('data-branch');
                const contact = btn.getAttribute('data-contact');

                document.getElementById('edit_uuid').value      = uuid;
                document.getElementById('edit_role').value      = role;
                document.getElementById('edit_full_name').value = name;
                document.getElementById('edit_username').value  = uname;
                document.getElementById('edit_password').value  = '';

                // Branch: only populate select if SuperAdmin (select exists); Admin has read-only text
                const branchSel = document.getElementById('edit_branch');
                if (branchSel) {
                    for (let opt of branchSel.options) {
                        opt.selected = (opt.value === branch);
                    }
                }

                const rawDigits = contact.replace(/^\+63\s*9/, '').replace(/\D/g, '').slice(0, 9);
                document.getElementById('edit_contact_display').value = formatContactDisplay(rawDigits);
                document.getElementById('edit_contact').value = rawDigits.length === 9
                    ? '+63 9' + rawDigits.slice(0,2) + ' ' + rawDigits.slice(2,5) + ' ' + rawDigits.slice(5)
                    : '';

                const badge = document.getElementById('editRoleBadge');
                badge.innerHTML = role === 'Admin'
                    ? '<i class="fa-solid fa-user-shield text-secondary me-1"></i>Admin'
                    : '<i class="fa-solid fa-user-nurse text-secondary me-1"></i>Staff';

                editModal.querySelectorAll('.is-invalid').forEach(el => el.classList.remove('is-invalid'));
            });
        }

        // ══════════════════════════════════════════════════════════════════════
        // ADD FORM wiring
        // ══════════════════════════════════════════════════════════════════════
        makePasswordToggle('toggleAddPassword', 'add_password', 'toggleAddPasswordIcon');

        const addContactD = document.getElementById('add_contact_display');
        const addContactH = document.getElementById('add_contact');
        if (addContactH && addContactH.value && addContactD) {
            const stored = addContactH.value.replace(/^\+63\s*9/, '').replace(/\D/g, '');
            if (stored) addContactD.value = formatContactDisplay(stored);
        }
        const addSyncFn = makeContactHandlers(addContactD, addContactH);
        makeFormValidator('addUserForm', 'addStaffSubmitBtn', 'add_contact_display', 'add_contact', addSyncFn);

        // Username suggestions (Add form)
        const fullNameInput = document.getElementById('add_full_name');
        const usernameInput = document.getElementById('add_username');
        const datalist      = document.getElementById('usernameSuggestions');
        const suggestHint   = document.getElementById('usernameSuggestHint');

        function slugify(str) {
            return str.toLowerCase()
                .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
                .replace(/[^a-z0-9]/g, '');
        }
        function buildSuggestions(fullName) {
            const parts = fullName.trim().split(/\s+/).filter(Boolean);
            if (!parts.length) return [];
            const slugs = parts.map(slugify);
            const first = slugs[0] || '', last = slugs[slugs.length - 1] || '';
            const mid   = slugs.length > 2 ? slugs[1] : '';
            const fInit = first.charAt(0), mInit = mid.charAt(0);
            const candidates = new Set();
            if (first) candidates.add(first);
            if (last)  candidates.add(last);
            if (first && last) {
                candidates.add(first + last);
                candidates.add(first + '.' + last);
                candidates.add(first + '_' + last);
                candidates.add(fInit + last);
                candidates.add(last + fInit);
                candidates.add(first + last.charAt(0));
            }
            if (mid) {
                candidates.add(first + mInit + last);
                candidates.add(fInit + mInit + last);
            }
            const bases = [...candidates].slice(0, 4);
            ['1','2','01','123'].forEach(n => bases.forEach(b => candidates.add(b + n)));
            return [...candidates].filter(s => s.length >= 3).slice(0, 16);
        }
        function refreshDatalist() {
            const suggestions = buildSuggestions(fullNameInput.value);
            datalist.innerHTML = '';
            suggestions.forEach(s => {
                const opt = document.createElement('option');
                opt.value = s;
                datalist.appendChild(opt);
            });
            suggestHint.style.display = suggestions.length > 0 ? '' : 'none';
        }
        if (fullNameInput && usernameInput && datalist) {
            fullNameInput.addEventListener('input', refreshDatalist);
            fullNameInput.addEventListener('blur',  refreshDatalist);
            usernameInput.addEventListener('focus', function () {
                if (!this.value && fullNameInput.value.trim()) refreshDatalist();
            });
        }

        // ══════════════════════════════════════════════════════════════════════
        // EDIT FORM wiring
        // ══════════════════════════════════════════════════════════════════════
        makePasswordToggle('toggleEditPassword', 'edit_password', 'toggleEditPasswordIcon');

        const editContactD = document.getElementById('edit_contact_display');
        const editContactH = document.getElementById('edit_contact');
        if (editContactH && editContactH.value && editContactD) {
            const stored = editContactH.value.replace(/^\+63\s*9/, '').replace(/\D/g, '');
            if (stored) editContactD.value = formatContactDisplay(stored);
        }
        const editSyncFn = makeContactHandlers(editContactD, editContactH);
        makeFormValidator('editStaffForm', 'editStaffSubmitBtn', 'edit_contact_display', 'edit_contact', editSyncFn);

        // ══════════════════════════════════════════════════════════════════════
        // DELETE MODAL
        // ══════════════════════════════════════════════════════════════════════
        const deleteModal = document.getElementById('deleteUserModal');
        if (deleteModal) {
            deleteModal.addEventListener('show.bs.modal', function (event) {
                const btn = event.relatedTarget;
                document.getElementById('del_uuid').value               = btn.getAttribute('data-uuid');
                document.getElementById('del_role').value               = btn.getAttribute('data-role');
                document.getElementById('del_display_name').textContent = btn.getAttribute('data-name');
                document.getElementById('del_display_role').textContent = btn.getAttribute('data-role');
            });
            const deleteForm = document.getElementById('deleteUserForm');
            const deleteBtn  = document.getElementById('deleteConfirmBtn');
            if (deleteForm && deleteBtn) {
                deleteForm.addEventListener('submit', function () {
                    deleteBtn.disabled  = true;
                    deleteBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span>Deleting…';
                });
            }
        }

        // ══════════════════════════════════════════════════════════════════════
        // BULK SELECT + DELETE
        // ══════════════════════════════════════════════════════════════════════
        const selectAll            = document.getElementById('selectAllCheckbox');
        const bulkActionsBtn       = document.getElementById('bulkActionsBtn');
        const bulkDeleteBtn        = document.getElementById('bulkDeleteBtn');
        const bulkDeleteModal      = document.getElementById('bulkDeleteModal');
        const bulkDeleteForm       = document.getElementById('bulkDeleteForm');
        const bulkDeleteConfirmBtn = document.getElementById('bulkDeleteConfirmBtn');

        function getCheckedBoxes() {
            return [...document.querySelectorAll('.row-checkbox:checked')];
        }
        function updateBulkState() {
            const checked = getCheckedBoxes();
            const total   = document.querySelectorAll('.row-checkbox').length;
            if (bulkActionsBtn) bulkActionsBtn.disabled = checked.length === 0;
            if (selectAll) {
                selectAll.checked       = checked.length > 0 && checked.length === total;
                selectAll.indeterminate = checked.length > 0 && checked.length < total;
            }
            document.querySelectorAll('.row-checkbox').forEach(function (cb) {
                cb.closest('tr').classList.toggle('table-active', cb.checked);
            });
        }
        if (selectAll) {
            selectAll.addEventListener('change', function () {
                document.querySelectorAll('.row-checkbox').forEach(cb => cb.checked = selectAll.checked);
                updateBulkState();
            });
        }
        document.querySelectorAll('.row-checkbox').forEach(cb => cb.addEventListener('change', updateBulkState));

        if (bulkDeleteBtn) {
            bulkDeleteBtn.addEventListener('click', function (e) {
                e.preventDefault();
                const checked = getCheckedBoxes();
                if (!checked.length) return;
                document.getElementById('bulkDeleteCount').textContent = checked.length;
                const nameList = document.getElementById('bulkDeleteNameList');
                nameList.innerHTML = '';
                checked.forEach(function (cb) {
                    const row = cb.closest('tr');
                    const li  = document.createElement('li');
                    li.textContent = row.cells[2].textContent.trim() + ' (' + row.cells[3].textContent.trim() + ')';
                    nameList.appendChild(li);
                });
                const hiddenWrap = document.getElementById('bulkDeleteHiddenFields');
                hiddenWrap.innerHTML = '';
                checked.forEach(function (cb) {
                    const inp = document.createElement('input');
                    inp.type  = 'hidden';
                    inp.name  = 'selected_users[]';
                    inp.value = cb.value;
                    hiddenWrap.appendChild(inp);
                });
                new bootstrap.Modal(bulkDeleteModal).show();
            });
        }
        if (bulkDeleteForm && bulkDeleteConfirmBtn) {
            bulkDeleteForm.addEventListener('submit', function () {
                bulkDeleteConfirmBtn.disabled  = true;
                bulkDeleteConfirmBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1" role="status" aria-hidden="true"></span>Deleting…';
            });
        }

        // ══════════════════════════════════════════════════════════════════════
        // SEARCH CLEAR
        // ══════════════════════════════════════════════════════════════════════
        const clearBtn    = document.getElementById('staffSearchClear');
        const searchInput = document.getElementById('staffSearchInput');
        if (clearBtn && searchInput) {
            clearBtn.addEventListener('click', function (e) {
                e.preventDefault();
                searchInput.value = '';
                searchInput.closest('form').submit();
            });
        }

        // ══════════════════════════════════════════════════════════════════════
        // SUCCESS: wipe ?success= from URL after showing alert
        // ══════════════════════════════════════════════════════════════════════
        <?php if ($add_success !== ''): ?>
        (function () {
            const params = new URLSearchParams();
            <?php if ($selected_branch !== ''): ?>params.set('branch', <?= json_encode($selected_branch) ?>);<?php endif; ?>
            <?php if ($search_raw !== ''): ?>params.set('q', <?= json_encode($search_raw) ?>);<?php endif; ?>
            <?php if ($page > 1): ?>params.set('page', <?= $page ?>);<?php endif; ?>
            const cleanUrl = window.location.pathname + (params.toString() ? '?' + params.toString() : '');
            history.replaceState(null, '', cleanUrl);
            setTimeout(function () { window.location.replace(cleanUrl); }, 2500);
        })();
        <?php endif; ?>

        // ══════════════════════════════════════════════════════════════════════
        // Re-open modal on server-side validation error
        // ══════════════════════════════════════════════════════════════════════
        <?php if ($add_error !== ''): ?>
            new bootstrap.Modal(document.getElementById('addUserModal')).show();
        <?php endif; ?>
        <?php if ($edit_error !== ''): ?>
            new bootstrap.Modal(document.getElementById('editUserModal')).show();
        <?php endif; ?>

    });
    </script>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>