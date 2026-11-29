<?php
// admin/admin_monitor_branch.php — Branch monitoring dashboard
//   SuperAdmin (user_id === 'S-ADMIN-2022-2026-1011') → sees every branch (NCR + Cavite)
//   Admin                                              → sees only their own assigned branch
//
// Metrics shown per branch:
//   - Patients records at the branch      (patient_record.branch_scope)
//   - Patients transferred into the branch   (patient_record.transferred_branch)
//   - Admin accounts assigned to the branch
//   - Staff accounts assigned to the branch
//
// Patient counts are derived from the blind-index columns (branch_scope_idx /
// transferred_branch_idx) so we never have to decrypt the whole patient_record
// table just to produce a headcount. Admin/staff branch columns have no blind
// index (see migration.sql), so those two tables are decrypted in full — they
// are expected to stay small (tens/hundreds of rows), so this is cheap.

require_once __DIR__ . '/../auth/guard.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/blind_index.php';
require_once __DIR__ . '/../config/scheduled_tasks.php';

if (!in_array($_SESSION['role'], ['Admin'], true)) {
    header('Location: ../login/Loginpage.php');
    exit;
}

// ── Resolve caller identity ───────────────────────────────────────────────────
const SUPER_ADMIN_ID = 'S-ADMIN-2022-2026-1011';
$is_super_admin = ($_SESSION['user_id'] === SUPER_ADMIN_ID);

$db = getDBConnection();
runScheduledTasksIfDue($db);
// ── Read & clear session flash messages (set by stock_handler.php) ──────────
$flash_success = '';
$flash_error   = '';
if (!empty($_SESSION['flash_success'])) {
    $flash_success = htmlspecialchars(trim($_SESSION['flash_success']));
    unset($_SESSION['flash_success']);
}
if (!empty($_SESSION['flash_error'])) {
    $flash_error = htmlspecialchars(trim($_SESSION['flash_error']));
    unset($_SESSION['flash_error']);
}

// ── Resolve caller branch (same pattern as admin_roles.php) ──────────────────
if (!$is_super_admin && (!isset($_SESSION['branch']) || $_SESSION['branch'] === '' || $_SESSION['branch'] === '—')) {
    $stmt_br = $db->prepare("SELECT branch FROM admin WHERE id = ? LIMIT 1");
    $stmt_br->bind_param('s', $_SESSION['id']);
    $stmt_br->execute();
    $row_br = $stmt_br->get_result()->fetch_assoc();
    $stmt_br->close();

    $raw_branch = ($row_br && !empty($row_br['branch']))
        ? (Encryption::decrypt($row_br['branch']) ?? '')
        : '';

    $_SESSION['branch'] = ($raw_branch === '—') ? '' : $raw_branch;
}

$caller_branch = $is_super_admin ? '' : ($_SESSION['branch'] ?? '');

// ── Branch list (kept identical to admin_roles.php so both pages agree) ──────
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

// SuperAdmin monitors every branch; a regular Admin only ever sees their own.
$branches_to_monitor = $is_super_admin ? $all_branches : ($caller_branch !== '' ? [$caller_branch] : []);

// ── Branch active/inactive status (SuperAdmin-controlled) ────────────────────
// A branch with no row here defaults to Active — no backfill needed.
// branch_name is encrypted (matches arv_stocks pattern); decrypt to match
// against the known branch list rather than looking up by blind index one
// at a time, since we need to walk every row anyway.
$branch_active_status = array_fill_keys($all_branches, true);
try {
    $res = $db->query("SELECT branch_name, is_active FROM branch_status");
    while ($res && $row = $res->fetch_assoc()) {
        $b = Encryption::decrypt($row['branch_name']) ?? '';
        if ($b !== '' && isset($branch_active_status[$b])) {
            $branch_active_status[$b] = (bool)$row['is_active'];
        }
    }
} catch (Exception $e) {
    error_log('admin_monitor_branch — branch status fetch error: ' . $e->getMessage());
}

// ── Patient counts per branch — via blind index, no decryption needed ────────
$records_counts  = []; // branch_scope_idx      => distinct patient count
$transferred_counts = []; // transferred_branch_idx => distinct patient count

try {
    $res = $db->query(
        "SELECT branch_scope_idx, COUNT(DISTINCT patient_no) AS cnt
         FROM   patient_record
         GROUP BY branch_scope_idx"
    );
    while ($res && $row = $res->fetch_assoc()) {
        $records_counts[$row['branch_scope_idx']] = (int) $row['cnt'];
    }
} catch (Exception $e) {
    error_log('admin_monitor_branch — records count error: ' . $e->getMessage());
}

try {
    $res = $db->query(
        "SELECT transferred_branch_idx, COUNT(DISTINCT patient_no) AS cnt
         FROM   patient_record
         WHERE  transferred_branch_idx IS NOT NULL
         GROUP BY transferred_branch_idx"
    );
    while ($res && $row = $res->fetch_assoc()) {
        $transferred_counts[$row['transferred_branch_idx']] = (int) $row['cnt'];
    }
} catch (Exception $e) {
    error_log('admin_monitor_branch — transferred count error: ' . $e->getMessage());
}

// ── System-wide unique patient count (header card) ───────────────────────────
$total_unique_patients = 0;
try {
    $res = $db->query("SELECT COUNT(DISTINCT patient_no) AS cnt FROM patient_record");
    if ($res && $row = $res->fetch_assoc()) {
        $total_unique_patients = (int) $row['cnt'];
    }
} catch (Exception $e) {
    error_log('admin_monitor_branch — total patient count error: ' . $e->getMessage());
}

// ── Admin / Staff counts per branch — branch column has no blind index,     ──
// ── so these two (small) tables are decrypted in full and grouped in PHP.  ──
$admin_counts = array_fill_keys($all_branches, 0);
$staff_counts = array_fill_keys($all_branches, 0);
$stock_counts = array_fill_keys($all_branches, 0);

try {
    // SuperAdmin's own row is excluded — SuperAdmin has no branch assignment.
    $super_admin_id = SUPER_ADMIN_ID;
    $stmt = $db->prepare("SELECT branch FROM admin WHERE id != ?");
    $stmt->bind_param('s', $super_admin_id);
    $stmt->execute();
    $res = $stmt->get_result();
    while ($row = $res->fetch_assoc()) {
        $b = Encryption::decrypt($row['branch']) ?? '';
        if ($b !== '' && isset($admin_counts[$b])) $admin_counts[$b]++;
    }
    $stmt->close();
} catch (Exception $e) {
    error_log('admin_monitor_branch — admin count error: ' . $e->getMessage());
}

try {
    $res = $db->query("SELECT branch FROM staff");
    while ($res && $row = $res->fetch_assoc()) {
        $b = Encryption::decrypt($row['branch']) ?? '';
        if ($b !== '' && isset($staff_counts[$b])) $staff_counts[$b]++;
    }
} catch (Exception $e) {
    error_log('admin_monitor_branch — staff count error: ' . $e->getMessage());
}

// ── Fetch ARV Stocks per branch (total + per-brand breakdown) ───────────
$all_arv_brands = ['Verorab', 'Abhayrab', 'RabAvert', 'ChiroRab', 'VaxiRab N'];
$stock_by_brand  = []; // [branch => [brand => qty, ...]]
foreach ($all_branches as $b) {
    $stock_by_brand[$b] = array_fill_keys($all_arv_brands, 0);
}

try {
    $res = $db->query("SELECT branch_name, brand_name, quantity FROM arv_stocks");
    while ($res && $row = $res->fetch_assoc()) {
        $b = Encryption::decrypt($row['branch_name']) ?? '';
        if ($b === '' || !isset($stock_counts[$b])) continue;

        $stock_counts[$b] += (int)$row['quantity'];

        if (isset($stock_by_brand[$b]) && in_array($row['brand_name'], $all_arv_brands, true)) {
            $stock_by_brand[$b][$row['brand_name']] = (int)$row['quantity'];
        }
    }
} catch (Exception $e) {
    error_log('admin_monitor_branch — stock count error: ' . $e->getMessage());
}

// ── Assemble per-branch stats for whichever branches this caller may view ────
$branch_stats = [];
foreach ($branches_to_monitor as $b) {
    $regIdx   = BlindIndex::of($b, 'branch_scope');
    $transIdx = BlindIndex::of($b, 'transferred_branch');

    $records  = $records_counts[$regIdx]    ?? 0;
    $transferred = $transferred_counts[$transIdx] ?? 0;

    $branch_stats[$b] = [
        'records'  => $records,
        'transferred' => $transferred,
        'total_scope' => $records + $transferred,
        'admins'      => $admin_counts[$b] ?? 0,
        'staff'       => $staff_counts[$b] ?? 0,
        'stocks'       => $stock_counts[$b] ?? 0,
        'active'       => $branch_active_status[$b] ?? true,
    ];
}

// Sort by total patient scope, descending. Matters for the SuperAdmin table;
// harmless no-op for a single-branch Admin view.
uasort($branch_stats, fn($x, $y) => $y['total_scope'] <=> $x['total_scope']);

// ── Grand totals for the header cards ────────────────────────────────────────
$grand_admins = array_sum($admin_counts);
$grand_staff  = array_sum($staff_counts);
$grand_stocks = array_sum($stock_counts);
$grand_branches_active = count(array_filter($branch_active_status));

// ── Optional branch filter (SuperAdmin only — Admin is always locked) ────────
$selected_branch = trim($_GET['branch'] ?? '');
if ($is_super_admin && $selected_branch !== '' && isset($branch_stats[$selected_branch])) {
    $branch_stats = [$selected_branch => $branch_stats[$selected_branch]];
}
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

            <!-- ── Role banner for regular Admin ─────────────────────────── -->
            <?php if (!$is_super_admin): ?>
                <div class="alert alert-info border-0 rounded-3 py-2 px-3 mb-3 small d-flex align-items-center gap-2">
                    <i class="fa-solid fa-circle-info text-info"></i>
                    <span>
                        You are viewing monitoring data for <strong><?= htmlspecialchars($caller_branch) ?></strong> only.
                        Branch-wide monitoring is available to the Chief Operating Officer.
                    </span>
                </div>
            <?php endif; ?>

            <!-- ── Stock update flash messages ─────────────────────────────── -->
            <?php if ($flash_success !== ''): ?>
            <div class="alert alert-success alert-dismissible fade show rounded-3 mb-3 small" role="alert">
                <i class="fa-solid fa-circle-check me-2"></i><?= $flash_success ?>
                <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
            </div>
            <?php endif; ?>
            <?php if ($flash_error !== ''): ?>
            <div class="alert alert-danger alert-dismissible fade show rounded-3 mb-3 small" role="alert">
                <i class="fa-solid fa-circle-xmark me-2"></i><?= $flash_error ?>
                <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
            </div>
            <?php endif; ?>

            <div class="mb-4">
                <h4 class="fw-bold text-dark mb-1">
                    <i class="fa-solid fa-chart-line me-2 text-primary"></i>Branch Monitoring
                </h4>
                <p class="text-muted small mb-0">
                    patient and personnel headcounts <?= $is_super_admin ? 'across all branches' : 'for your branch' ?>.
                </p>
            </div>

            <!-- ── Summary cards (SuperAdmin sees system-wide totals) ─────── -->
            <?php if ($is_super_admin): ?>
            <div class="row g-3 mb-4">
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Total Patients</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($total_unique_patients) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Total Admins</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($grand_admins) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Total Staff</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($grand_staff) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Active Branches</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($grand_branches_active) ?> / <?= count($all_branches) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Total ARV Stocks</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($grand_stocks) ?></div>
                        </div>
                    </div>
                </div>
            </div>
            <?php endif; ?>

            <!-- ── Branch filter (SuperAdmin only) ────────────────────────── -->
            <?php if ($is_super_admin): ?>
            <div class="d-flex justify-content-end mb-3">
                <div class="dropdown">
                    <button class="btn dropdown-toggle px-3 <?= $selected_branch !== '' ? 'btn-primary' : 'btn-outline-secondary bg-white text-dark border-secondary-subtle' ?>"
                            type="button" data-bs-toggle="dropdown">
                        <?= $selected_branch !== '' ? htmlspecialchars($selected_branch) : 'All Branches' ?>
                    </button>
                    <ul class="dropdown-menu" style="max-height: 320px; overflow-y: auto;">
                        <?php if ($selected_branch !== ''): ?>
                            <li><a class="dropdown-item text-danger fw-semibold" href="?"><i class="fa-solid fa-xmark me-2"></i>Clear Filter</a></li>
                            <li><hr class="dropdown-divider"></li>
                        <?php endif; ?>
                        <li><span class="dropdown-item disabled text-muted fw-bold" style="font-size:.8rem; letter-spacing:.05em;">NCR</span></li>
                        <?php foreach ($ncr_branches as $b): ?>
                            <li><a class="dropdown-item <?= $selected_branch === $b ? 'active' : '' ?>" href="?branch=<?= urlencode($b) ?>"><?= htmlspecialchars($b) ?></a></li>
                        <?php endforeach; ?>
                        <li><hr class="dropdown-divider my-1"></li>
                        <li><span class="dropdown-item disabled text-muted fw-bold" style="font-size:.8rem; letter-spacing:.05em;">CAVITE</span></li>
                        <?php foreach ($cavite_branches as $b): ?>
                            <li><a class="dropdown-item <?= $selected_branch === $b ? 'active' : '' ?>" href="?branch=<?= urlencode($b) ?>"><?= htmlspecialchars($b) ?></a></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            </div>
            <?php endif; ?>

            <!-- ── Per-branch table ────────────────────────────────────────── -->
            <div class="card border-0 shadow-sm rounded-3 overflow-hidden">
                <div class="table-responsive">
                    <table class="table align-middle mb-0 custom-staff-table">
                        <thead>
                            <tr>
                                <th scope="col" class="text-secondary fw-semibold py-3 px-4">Branch</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">Status</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">Patients (Records)</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">Patients (Records Transferred In)</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">Total In Scope</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">Admins</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">Staff</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">ARV Stock</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if (empty($branch_stats)): ?>
                                <tr>
                                    <td colspan="9" class="p-0">
                                        <div class="d-flex flex-column justify-content-center align-items-center text-muted" style="height: 180px;">
                                            <i class="fa-solid fa-chart-simple fa-2x mb-2"></i>
                                            No branch data available.
                                        </div>
                                    </td>
                                </tr>
                            <?php else: ?>
                                <?php foreach ($branch_stats as $branch => $s): ?>
                                    <tr>
                                        <td class="fw-medium text-dark px-4">
                                            <i class="fa-solid fa-map-marker-alt me-2 text-secondary"></i><?= htmlspecialchars($branch) ?>
                                        </td>
                                        <td class="text-center">
                                            <?php if ($s['active']): ?>
                                                <span class="badge bg-success-subtle text-success border border-success-subtle">
                                                    <i class="fa-solid fa-circle-check fa-xs me-1"></i>Active
                                                </span>
                                            <?php else: ?>
                                                <span class="badge bg-secondary-subtle text-secondary border border-secondary-subtle">
                                                    <i class="fa-solid fa-circle-xmark fa-xs me-1"></i>Inactive
                                                </span>
                                            <?php endif; ?>
                                        </td>
                                        <td class="text-center">
                                            <span class="badge bg-secondary-subtle text-secondary border border-secondary-subtle">
                                                <?= number_format($s['records']) ?>
                                            </span>
                                        </td>
                                        <td class="text-center">
                                            <span class="badge bg-primary-subtle text-primary border border-primary-subtle">
                                                <?= number_format($s['transferred']) ?>
                                            </span>
                                        </td>
                                        <td class="text-center fw-semibold text-dark">
                                            <?= number_format($s['total_scope']) ?>
                                        </td>
                                        <td class="text-center">
                                            <span class="badge bg-primary-subtle text-primary border border-primary-subtle">
                                                <i class="fa-solid fa-user-shield fa-xs me-1"></i><?= number_format($s['admins']) ?>
                                            </span>
                                        </td>
                                        <td class="text-center">
                                            <span class="badge bg-success-subtle text-success border border-success-subtle">
                                                <i class="fa-solid fa-user-nurse fa-xs me-1"></i><?= number_format($s['staff']) ?>
                                            </span>
                                        </td>
                                        <td class="text-center">
                                            <span class="badge bg-info-subtle text-info border border-info-subtle">
                                                <i class="fa-solid fa-vial fa-xs me-1"></i><?= number_format($s['stocks']) ?>
                                            </span>
                                        </td>                                        
                                        <td class="text-center">
                                            <div class="d-flex justify-content-center gap-1">
                                                <a href="admin_roles.php?branch=<?= urlencode($branch) ?>"
                                                class="btn btn-sm btn-outline-secondary rounded-3"
                                                title="View staff">
                                                    <i class="fa-solid fa-users fa-xs"></i>
                                                </a>
                                                <button class="btn btn-sm btn-outline-primary rounded-3" 
                                                        onclick="openStockModal('<?= addslashes($branch) ?>')" 
                                                        title="Manage Stock">
                                                    <i class="fa-solid fa-vial fa-xs"></i>
                                                </button>
                                                <?php if ($is_super_admin): ?>
                                                <button type="button"
                                                        class="btn btn-sm <?= $s['active'] ? 'btn-outline-secondary' : 'btn-outline-success' ?> rounded-3"
                                                        title="<?= $s['active'] ? 'Deactivate branch' : 'Activate branch' ?>"
                                                        data-bs-toggle="modal"
                                                        data-bs-target="#branchStatusModal"
                                                        data-branch="<?= htmlspecialchars($branch) ?>"
                                                        data-currently-active="<?= $s['active'] ? '1' : '0' ?>">
                                                    <i class="fa-solid <?= $s['active'] ? 'fa-toggle-on' : 'fa-toggle-off' ?> fa-xs"></i>
                                                </button>
                                                <?php endif; ?>
                                            </div>
                                        </td>                                    
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                        <?php if ($is_super_admin && count($branch_stats) > 1): ?>
                        <tfoot>
                            <tr class="table-light fw-semibold">
                                <td class="px-4">Total</td>
                                <td class="text-center"></td>
                                <td class="text-center"><?= number_format(array_sum(array_column($branch_stats, 'records'))) ?></td>
                                <td class="text-center"><?= number_format(array_sum(array_column($branch_stats, 'transferred'))) ?></td>
                                <td class="text-center"><?= number_format(array_sum(array_column($branch_stats, 'total_scope'))) ?></td>
                                <td class="text-center"><?= number_format(array_sum(array_column($branch_stats, 'admins'))) ?></td>
                                <td class="text-center"><?= number_format(array_sum(array_column($branch_stats, 'staff'))) ?></td>
                                <td class="text-center"><?= number_format(array_sum(array_column($branch_stats, 'stocks'))) ?></td>
                                <td></td>
                            </tr>
                        </tfoot>
                        <?php endif; ?>
                    </table>
                </div>
            </div>

            <p class="text-muted small mt-3 mb-0">
                <i class="fa-solid fa-circle-info me-1"></i>
                "Total In Scope" is the sum of patients records at a branch and patients records transferred into it.
                a patient transferred between branches may be counted at both, reflecting that both branches
                currently have visibility into that record.
            </p>

        </div>
    </div>

    <?php if ($is_super_admin): ?>
    <!-- ════════════════════════════════════════════════════════════════════════
         BRANCH STATUS TOGGLE — CONFIRM MODAL
    ═══════════════════════════════════════════════════════════════════════════ -->
    <div class="modal fade" id="branchStatusModal" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content border-0 shadow rounded-4">
                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark" id="branchStatusModalTitle">
                        <i class="fa-solid fa-triangle-exclamation me-2 text-warning"></i>Confirm Branch Status Change
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <form method="post" action="stock_handler.php" id="branchStatusForm">
                    <input type="hidden" name="action" value="toggle_branch_status">
                    <input type="hidden" name="branch" id="branchStatusBranchInput" value="">
                    <input type="hidden" name="set_active" id="branchStatusSetActiveInput" value="">
                    <div class="modal-body px-4 py-4 text-center">
                        <div id="branchStatusIconWrapper" class="d-inline-flex align-items-center justify-content-center rounded-circle mb-3"
                             style="width:64px; height:64px;">
                            <i id="branchStatusIcon" class="fa-solid fa-xl"></i>
                        </div>
                        <p class="text-dark mb-1" id="branchStatusVerb">You are about to change the status of:</p>
                        <p class="fw-bold text-dark fs-5 mb-3" id="branchStatusBranchName">—</p>
                        <div class="alert border-0 rounded-3 py-2 px-3 small text-start mb-0" id="branchStatusNote">
                            <i class="fa-solid fa-circle-info me-1"></i>
                            <span id="branchStatusNoteText"></span>
                        </div>
                    </div>
                    <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                        <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                        <button type="submit" class="btn rounded-3 px-4 py-2 fw-medium" id="branchStatusConfirmBtn">
                            <i class="fa-solid fa-toggle-on me-1"></i>Yes, Confirm
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>
    <?php endif; ?>

    <div class="modal fade" id="stockModal" tabindex="-1" aria-hidden="true">

    <div class="modal-dialog modal-dialog-centered">
        <div class="modal-content border-0 shadow rounded-4">
            <div class="modal-header bg-light rounded-top-4">
                <h5 class="modal-title fw-bold">Manage ARV Stock</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
            </div>
            <form id="stockUpdateForm" method="post" action="stock_handler.php">
                <div class="modal-body px-4 py-3">
                    <input type="hidden" name="action" value="update_stock">
                    <input type="hidden" name="branch" id="stockBranch">

                    <div class="mb-3">
                        <div class="d-flex justify-content-between align-items-center mb-2">
                            <label class="form-label small fw-semibold mb-0">Current Stock — <span id="stockModalBranchName" class="text-primary">—</span></label>
                        </div>
                        <div id="stockCurrentLevels" class="d-flex flex-wrap gap-2 p-2 bg-light rounded-3 border">
                            <!-- populated by JS -->
                        </div>
                    </div>

                    <div class="mb-3">
                        <label class="form-label small fw-semibold">ARV Brand</label>

                        <select name="brand" class="form-select bg-light" required>
                            <option value="">— Select Brand —</option>
                            <optgroup label="PVRV">
                                <option value="Verorab">Verorab</option>
                                <option value="Abhayrab">Abhayrab</option>
                            </optgroup>
                            <optgroup label="PCEC">
                                <option value="RabAvert">RabAvert</option>
                                <option value="ChiroRab">ChiroRab</option>
                                <option value="VaxiRab N">VaxiRab N</option>
                            </optgroup>
                        </select>
                    </div>
                    <div class="mb-3">
                        <label class="form-label small fw-semibold">Adjustment Quantity</label>
                        <div class="input-group">
                            <button type="button" class="btn btn-outline-danger" onclick="adjustAmt(-1)">-</button>
                            <input type="number" name="amount" id="stockAmount" class="form-control text-center" placeholder="0" required>
                            <button type="button" class="btn btn-outline-success" onclick="adjustAmt(1)">+</button>
                        </div>
                        <div class="form-text text-center small">Use negative values to reduce stock.</div>
                    </div>
                </div>
                <div class="modal-footer border-0 px-4 pb-4 pt-0">
                    <button type="button" class="btn btn-secondary rounded-3" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" class="btn btn-primary rounded-3">Update Stock</button>
                </div>
            </form>
        </div>
    </div>
    </div>

<script>
    const STOCK_BY_BRAND = <?= json_encode($stock_by_brand) ?>;

    function renderStockLevels(branch) {
        const container = document.getElementById('stockCurrentLevels');
        const levels = STOCK_BY_BRAND[branch] || {};
        const brands = Object.keys(levels);

        if (!brands.length) {
            container.innerHTML = '<span class="text-muted small">No stock data available.</span>';
            return;
        }

        container.innerHTML = brands.map(function (brand) {
            const qty = levels[brand];
            const cls = qty <= 0 ? 'bg-danger' : (qty < 100 ? 'bg-warning text-dark' : 'bg-primary');
            return `<span class="badge ${cls} rounded-pill px-2 py-1">
                        <i class="fa-solid fa-vial fa-xs me-1"></i>${brand}: <strong>${qty}</strong>
                    </span>`;
        }).join('');
    }

    function openStockModal(branch) {
        document.getElementById('stockBranch').value = branch;
        document.getElementById('stockModalBranchName').textContent = branch;
        document.getElementById('stockAmount').value = '';
        renderStockLevels(branch);
        new bootstrap.Modal(document.getElementById('stockModal')).show();
    }

function adjustAmt(val) {
        const input = document.getElementById('stockAmount');
        input.value = parseInt(input.value || 0) + val;
    }

    // ── Branch Status Toggle Modal ────────────────────────────────────────────
    const branchStatusModal = document.getElementById('branchStatusModal');
    if (branchStatusModal) {
        branchStatusModal.addEventListener('show.bs.modal', function (event) {
            const btn = event.relatedTarget;
            const branch = btn.getAttribute('data-branch') || '';
            const currentlyActive = btn.getAttribute('data-currently-active') === '1';
            const willActivate = !currentlyActive; // toggling flips it

            document.getElementById('branchStatusBranchInput').value = branch;
            document.getElementById('branchStatusSetActiveInput').value = willActivate ? '1' : '0';
            document.getElementById('branchStatusBranchName').textContent = branch;

            const title      = document.getElementById('branchStatusModalTitle');
            const verb       = document.getElementById('branchStatusVerb');
            const iconWrap   = document.getElementById('branchStatusIconWrapper');
            const icon       = document.getElementById('branchStatusIcon');
            const note       = document.getElementById('branchStatusNote');
            const noteText   = document.getElementById('branchStatusNoteText');
            const confirmBtn = document.getElementById('branchStatusConfirmBtn');

            if (willActivate) {
                title.innerHTML     = '<i class="fa-solid fa-circle-check me-2 text-success"></i>Confirm Activate Branch';
                verb.textContent    = 'You are about to activate:';
                iconWrap.className  = 'd-inline-flex align-items-center justify-content-center rounded-circle mb-3 bg-success bg-opacity-10';
                icon.className      = 'fa-solid fa-xl fa-toggle-on text-success';
                note.className      = 'alert alert-success border-0 rounded-3 py-2 px-3 small text-start mb-0';
                noteText.textContent = 'This branch will be marked Active and counted in the Active Branches summary.';
                confirmBtn.className = 'btn btn-success rounded-3 px-4 py-2 fw-medium';
                confirmBtn.innerHTML = '<i class="fa-solid fa-toggle-on me-1"></i>Yes, Activate';
            } else {
                title.innerHTML     = '<i class="fa-solid fa-triangle-exclamation me-2 text-danger"></i>Confirm Deactivate Branch';
                verb.textContent    = 'You are about to deactivate:';
                iconWrap.className  = 'd-inline-flex align-items-center justify-content-center rounded-circle mb-3 bg-danger bg-opacity-10';
                icon.className      = 'fa-solid fa-xl fa-toggle-off text-danger';
                note.className      = 'alert alert-warning border-0 rounded-3 py-2 px-3 small text-start mb-0';
                noteText.textContent = 'This branch will be marked Inactive in the monitoring dashboard. Records, staff, and stock data are unaffected.';
                confirmBtn.className = 'btn btn-danger rounded-3 px-4 py-2 fw-medium';
                confirmBtn.innerHTML = '<i class="fa-solid fa-toggle-off me-1"></i>Yes, Deactivate';
            }
        });

        const branchStatusForm = document.getElementById('branchStatusForm');
        const branchStatusConfirmBtn = document.getElementById('branchStatusConfirmBtn');
        if (branchStatusForm && branchStatusConfirmBtn) {
            branchStatusForm.addEventListener('submit', function () {
                branchStatusConfirmBtn.disabled  = true;
                branchStatusConfirmBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Saving…';
            });
        }
    }
    </script>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
    
    <?php if ($flash_success !== ''): ?>
    <script>
        setTimeout(function () {
            const el = document.querySelector('.alert-success');
            if (el) { el.classList.remove('show'); setTimeout(() => el.remove(), 300); }
        }, 2500);
    </script>
    <?php endif; ?>
</body>
</html>