<?php
// admin/admin_patient_record.php
require_once __DIR__ . '/../auth/guard.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/blind_index.php';

// if (!in_array($_SESSION['role'], ['Admin'], true)) {
//     header('Location: ../login/Loginpage.php');
//     exit;
// }

if (!in_array($_SESSION['role'], ['Admin', 'Staff'], true)) {
    header('Location: ../login/Loginpage.php');
    exit;
}

$can_delete = ($_SESSION['role'] === 'Admin');

const SUPER_ADMIN_ID = 'S-ADMIN-2022-2026-1011';
$is_super_admin = ($_SESSION['user_id'] === SUPER_ADMIN_ID);
$caller_branch  = $is_super_admin ? '' : ($_SESSION['branch'] ?? '');

$db = getDBConnection();

// ── Filters ───────────────────────────────────────────────────────────────────
$search_raw      = trim($_GET['q']        ?? '');
$selected_branch = trim($_GET['branch']   ?? '');
$selected_status = trim($_GET['status']   ?? '');
$selected_cat    = trim($_GET['category'] ?? '');
$selected_trans_branch = trim($_GET['trans_branch'] ?? '');
$page            = max(1, (int)($_GET['page'] ?? 1));
$per_page        = 10;

// ── Fetch ARV Stock ────────────────────────────────────────────────────────
// SuperAdmin can pick ANY branch as "Initial Branch" in the New/Edit Record
// modal, independent of the page-level branch filter. So a single flat
// stock map isn't enough for them — we build a full branch → brand → qty
// map and let JS pick the right slice based on whatever branch is actually
// selected in the form. Admin/Staff stay locked to their one branch.
$all_possible_brands = ['Verorab', 'Abhayrab', 'RabAvert', 'ChiroRab', 'VaxiRab N'];

$branch_to_check     = $is_super_admin ? ($selected_branch ?: '') : $caller_branch;
$current_stock_info  = array_fill_keys($all_possible_brands, 0);
$all_branch_stocks   = []; // only populated (and only sent to JS) for SuperAdmin
$stock_branch_known  = ($branch_to_check !== '');


try {
    $res = $db->query("SELECT branch_name, brand_name, quantity FROM arv_stocks");
    while ($res && $row = $res->fetch_assoc()) {
        $bName = Encryption::decrypt($row['branch_name']) ?? '';
        if ($bName === '' || !in_array($row['brand_name'], $all_possible_brands, true)) continue;

        // Always build the full branch → brand → qty map — a dose can be
        // administered at either the Initial Branch or the Transferred
        // Branch, and either one can be any branch regardless of the
        // caller's own role/branch, so the stock check needs the full
        // matrix for every role, not just SuperAdmin.
        if (!isset($all_branch_stocks[$bName])) {
            $all_branch_stocks[$bName] = array_fill_keys($all_possible_brands, 0);
        }
        $all_branch_stocks[$bName][$row['brand_name']] = (int)$row['quantity'];

        if ($bName === $branch_to_check) {
            $current_stock_info[$row['brand_name']] = (int)$row['quantity'];
        }
    }
} catch (Exception $e) {
    error_log('admin_patient_record — stock fetch error: ' . $e->getMessage());
}

// ── Age calculator ────────────────────────────────────────────────────────────
function calcAge(string $dob): int {
    if ($dob === '' || $dob === '—') return 0;
    try {
        $birth = new DateTime($dob);
        $today = new DateTime('today');
        return (int)$birth->diff($today)->y;
    } catch (Exception $e) {
        return 0;
    }
}

// Same dose schedule used by cron/send_vaccination_reminders.php
function recordDoseSchedule(string $category): array {
    if ($category === 'I')       return [];
    if ($category === 'Booster') return ['Day 0' => 0, 'Day 3' => 3];
    return ['Day 0' => 0, 'Day 3' => 3, 'Day 7' => 7, 'Day 21/28' => 21];
}

// ── Build WHERE clauses ───────────────────────────────────────────────────────
$where  = [];
$params = [];
$types  = '';

// Branch scope guard — use blind index since branch_scope is now encrypted
if (!$is_super_admin) {
    $where[]  = '(pr.branch_scope_idx = ? OR pr.transferred_branch_idx = ?)';
    $params[] = BlindIndex::of($caller_branch, 'branch_scope');
    $params[] = BlindIndex::of($caller_branch, 'transferred_branch');
    $types   .= 'ss';
}

if ($selected_branch !== '') {
    $where[]  = 'pr.initial_branch_idx = ?';
    $params[] = BlindIndex::of($selected_branch, 'initial_branch');
    $types   .= 's';
}

if ($selected_trans_branch !== '') {                                    
    $where[]  = 'pr.transferred_branch_idx = ?';
    $params[] = BlindIndex::of($selected_trans_branch, 'transferred_branch');
    $types   .= 's';
}

if ($selected_status !== '') {
    $where[]  = 'pr.record_status_idx = ?';
    $params[] = BlindIndex::of($selected_status, 'record_status');
    $types   .= 's';
}

if ($selected_cat !== '') {
    $where[]  = 'pr.exp_category_idx = ?';
    $params[] = BlindIndex::of($selected_cat, 'exp_category');
    $types   .= 's';
}

// Search: by patient_no (plain) or patient_name (blind index)
if ($search_raw !== '') {
    $nameIdx  = BlindIndex::of($search_raw, 'full_name');
    $where[]  = '(pr.patient_no LIKE ? OR pr.patient_name_idx = ?)';
    $params[] = '%' . $search_raw . '%';
    $params[] = $nameIdx;
    $types   .= 'ss';
}

$whereSql = $where ? 'WHERE ' . implode(' AND ', $where) : '';

// ── Count total ───────────────────────────────────────────────────────────────
$countSql = "
    SELECT COUNT(*) AS cnt
    FROM patient_record pr
    INNER JOIN (
        SELECT patient_no, MAX(created_at) AS latest_at
        FROM   patient_record
        GROUP BY patient_no
    ) AS latest ON pr.patient_no = latest.patient_no
                AND pr.created_at = latest.latest_at
    $whereSql
";
$countStmt = $db->prepare($countSql);
if ($params) {
    $countStmt->bind_param($types, ...$params);
}
$countStmt->execute();
$total_records = (int)$countStmt->get_result()->fetch_assoc()['cnt'];
$countStmt->close();

$total_pages = max(1, (int)ceil($total_records / $per_page));
$page        = min($page, $total_pages);
$offset      = ($page - 1) * $per_page;

// ── Fetch page ────────────────────────────────────────────────────────────────
$dataSql = "
    SELECT pr.id,
           pr.patient_no,
           pr.patient_name,
           pr.dob,
           pr.gender,
           pr.initial_branch,
           pr.transferred_branch,
           pr.exp_category,
           pr.record_status,
           pr.date_exposure,
           pr.pro_designation,
           pr.type_exposure,
           pr.source_exposure,
           pr.animal_status,
           pt.username       AS acct_username,
           pt.profile_image  AS acct_profile_image
    FROM patient_record pr
    INNER JOIN (
        SELECT patient_no, MAX(created_at) AS latest_at
        FROM   patient_record
        GROUP BY patient_no
    ) AS latest ON pr.patient_no = latest.patient_no
                AND pr.created_at = latest.latest_at
    LEFT JOIN patient pt ON pt.linked_record_no = pr.patient_no
    $whereSql
    ORDER BY pr.created_at DESC
    LIMIT  ? OFFSET ?
";

$dataParams = array_merge($params, [$per_page, $offset]);
$dataTypes  = $types . 'ii';

$dataStmt = $db->prepare($dataSql);
$dataStmt->bind_param($dataTypes, ...$dataParams);
$dataStmt->execute();
$raw_records = $dataStmt->get_result()->fetch_all(MYSQLI_ASSOC);
$dataStmt->close();

// ── Decrypt name/dob + attach last_dose ──────────────────────────────────────
$paged_records = [];
foreach ($raw_records as $r) {
    $r['patient_name_dec']       = Encryption::decrypt($r['patient_name']);
    $r['dob_dec']                = Encryption::decrypt($r['dob']);
    $r['gender_dec']             = Encryption::decrypt($r['gender']);
    $r['initial_branch_dec']     = Encryption::decrypt($r['initial_branch']);
    $r['transferred_branch_dec'] = $r['transferred_branch']
                                     ? Encryption::decrypt($r['transferred_branch'])
                                     : '';
    $r['date_exposure_dec']      = $r['date_exposure']
                                     ? Encryption::decrypt($r['date_exposure'])
                                     : '';
    $r['type_exposure_dec']      = $r['type_exposure']
                                     ? Encryption::decrypt($r['type_exposure'])
                                     : '';
    $r['source_exposure_dec']    = $r['source_exposure']
                                     ? Encryption::decrypt($r['source_exposure'])
                                     : '';
    $r['exp_category_dec']       = Encryption::decrypt($r['exp_category']);
    $r['pro_designation_dec']    = Encryption::decrypt($r['pro_designation']);
    $r['record_status_dec']      = Encryption::decrypt($r['record_status']);
    $r['animal_status_dec']      = $r['animal_status']
                                     ? Encryption::decrypt($r['animal_status'])
                                     : '';
    $r['has_account']  = $r['acct_username'] !== null;
        // $r['profile_url']  = $r['acct_profile_image']
        //     ? '/Ivax_Medical_Solution/' . ltrim($r['acct_profile_image'], '/')
        //     : null;
            $r['profile_url']  = $r['acct_profile_image']
            ? '/' . ltrim($r['acct_profile_image'], '/')
            : null;

        // All doses for this record — gives us both the "last dose" and the
    // schedule status (yellow/red) from a single query.
    $dstmt = $db->prepare(
        "SELECT dose_label, dose_date FROM vaccination_doses
         WHERE  record_id = ? AND dose_date IS NOT NULL
         ORDER BY dose_date DESC"
    );
    $dstmt->bind_param('s', $r['id']);
    $dstmt->execute();
    $doseRows = $dstmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $dstmt->close();

    $r['last_dose']      = $doseRows ? $doseRows[0]['dose_label'] : '—';
    $r['last_dose_date'] = $doseRows ? $doseRows[0]['dose_date']  : '';

    // ── Schedule flag (same rules as cron/send_vaccination_reminders.php) ──
    $r['sched_flag'] = null;
    if ($r['record_status_dec'] === 'Ongoing') {
        $schedule = recordDoseSchedule($r['exp_category_dec']);

        if (!empty($schedule)) {
            $administered = [];
            $baseline     = $r['date_exposure_dec'];
            foreach ($doseRows as $d) {
                $administered[$d['dose_label']] = $d['dose_date'];
                if ($d['dose_label'] === 'Day 0') $baseline = $d['dose_date'];
            }

            if ($baseline !== '') {
                foreach ($schedule as $label => $offsetDays) {
                    if (isset($administered[$label])) continue; // already given

                    try {
                        $dueDt = (new DateTime($baseline))->modify("+{$offsetDays} days");
                    } catch (Exception $e) { break; }

                    $daysDiff = (int)(new DateTime('today'))->diff($dueDt)->format('%r%a');

                    if ($daysDiff < 0) {
                        $n = abs($daysDiff);
                        $r['sched_flag'] = [
                            'type' => 'red',
                            'text' => "{$label} overdue · {$n} day" . ($n === 1 ? '' : 's'),
                            'due'  => $dueDt->format('Y-m-d'),
                        ];
                    } elseif ($daysDiff <= 1) {
                        $r['sched_flag'] = [
                            'type' => 'yellow',
                            'text' => "{$label} due " . ($daysDiff === 0 ? 'today' : 'tomorrow'),
                            'due'  => $dueDt->format('Y-m-d'),
                        ];
                    }
                    break; // only the NEXT pending dose matters
                }
            }
        }
    }

    $paged_records[] = $r;
}

// ── Branches list ─────────────────────────────────────────────────────────────
$ncr_branches = [
    'Las Piñas','Valenzuela','Caloocan South','Novaliches',
    'Mandaluyong','Parañaque','Tondo, Manila','Alabang, Muntinlupa',
    'Better Living, Parañaque City','San Miguel, Pasig City','Catmon, Malabon City',
];
$cavite_branches = [
    'Imus City, Cavite','Molino Bacoor City, Cavite',
    'Revilla Park Bacoor City, Cavite','Noveleta, Cavite',
    'Naic, Cavite','General Trias City, Cavite',
    'Kawit, Cavite','Mendez, Tagaytay','Silang, Cavite',
];
$all_branches = array_merge($ncr_branches, $cavite_branches);

// ── Read & clear session flash messages ──────────────────────────────────────
// Session is already started by config/session.php (via auth/guard.php)
$add_success = '';
$add_error   = '';
if (!empty($_SESSION['flash_success'])) {
    $add_success = htmlspecialchars(trim($_SESSION['flash_success']));
    unset($_SESSION['flash_success']);
}
if (!empty($_SESSION['flash_error'])) {
    $add_error = htmlspecialchars(trim($_SESSION['flash_error']));
    unset($_SESSION['flash_error']);
}

function pageUrl2(int $p, array $qp): string {
    return '?' . http_build_query(array_merge($qp, ['page' => $p]));
}

// ── Branch <optgroup> helper ──────────────────────────────────────────────────
ob_start(); ?>
<option value="">— Branch —</option>
<optgroup label="NCR">
    <?php foreach ($ncr_branches as $b): ?>
        <option value="<?= htmlspecialchars($b) ?>"><?= htmlspecialchars($b) ?></option>
    <?php endforeach; ?>
</optgroup>
<optgroup label="Cavite">
    <?php foreach ($cavite_branches as $b): ?>
        <option value="<?= htmlspecialchars($b) ?>"><?= htmlspecialchars($b) ?></option>
    <?php endforeach; ?>
</optgroup>
<?php $branch_opts = ob_get_clean(); ?>

<?php ob_start(); ?>
<option value="">— ARV Brand —</option>
<optgroup label="PVRV (Purified Vero Cell Rabies Vaccine)">
    <option value="Verorab">Verorab</option>
    <option value="Abhayrab">Abhayrab</option>
</optgroup>
<optgroup label="PCEC (Purified Chick Embryo Cell Vaccine)">
    <option value="RabAvert">RabAvert</option>
    <option value="ChiroRab">ChiroRab</option>
    <option value="VaxiRab N">VaxiRab N</option>
</optgroup>
<?php $arv_brand_opts = ob_get_clean(); ?>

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

        <div class="container-fluid px-4 py-3 overflow-y-auto" style="height:calc(100vh - 60px);">

            <!-- Branch banner -->
            <?php if (!$is_super_admin): ?>
            <div class="alert alert-info border-0 rounded-3 py-2 px-3 mb-3 small d-flex align-items-center gap-2">
                <i class="fa-solid fa-circle-info text-info"></i>
                <span>View, Edit and Delete records for <strong><?= htmlspecialchars($caller_branch) ?></strong> only.</span>
            </div>
            <?php endif; ?>

            <!-- Stock Banner -->
            <?php if (!$is_super_admin || $stock_branch_known): ?>
            <div class="alert alert-light border border-secondary-subtle rounded-3 py-2 px-3 mb-3 small d-flex align-items-center justify-content-between">
                <div class="d-flex align-items-center gap-2">
                    <i class="fa-solid fa-vials text-primary"></i>
                    <span class="fw-semibold text-dark">
                        Branch ARV Stock<?= $is_super_admin ? ' — ' . htmlspecialchars($branch_to_check) : '' ?>:
                    </span>
                </div>
                <div class="d-flex gap-3">
                    <?php foreach ($current_stock_info as $brand => $qty): ?>
                        <span class="badge <?= $qty < 10 ? 'bg-danger' : 'bg-secondary-subtle text-secondary' ?> rounded-pill">
                            <?= htmlspecialchars($brand) ?>: <strong><?= number_format($qty) ?></strong>
                        </span>
                    <?php endforeach; ?>
                </div>
            </div>
            <?php else: ?>
            <div class="alert alert-light border border-secondary-subtle rounded-3 py-2 px-3 mb-3 small d-flex align-items-center gap-2 text-muted">
                <i class="fa-solid fa-vials text-secondary"></i>
                <span>Select a branch filter above, or pick a branch in the New Record form, to view its ARV stock.</span>
            </div>
            <?php endif; ?>          

            <!-- Alerts -->
            <?php if ($add_success !== ''): ?>
            <div class="alert alert-success alert-dismissible fade show rounded-3 mb-3" role="alert">
                <i class="fa-solid fa-circle-check me-2"></i><?= $add_success ?>
                <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
            </div>
            <?php endif; ?>
            <?php if ($add_error !== ''): ?>
            <div class="alert alert-danger alert-dismissible fade show rounded-3 mb-3" role="alert">
                <i class="fa-solid fa-circle-xmark me-2"></i><?= $add_error ?>
                <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
            </div>
            <?php endif; ?>

            <!-- ── Toolbar ────────────────────────────────────────────────── -->
            <div class="d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-3 mb-4">

                <!-- Search -->
                <form method="get" action="" class="d-flex position-relative" style="max-width:350px; width:100%;">
                    <?php if ($selected_branch !== ''): ?><input type="hidden" name="branch"   value="<?= htmlspecialchars($selected_branch) ?>"><?php endif; ?>
                    <?php if ($selected_status !== ''): ?><input type="hidden" name="status"   value="<?= htmlspecialchars($selected_status) ?>"><?php endif; ?>
                    <?php if ($selected_cat    !== ''): ?><input type="hidden" name="category" value="<?= htmlspecialchars($selected_cat) ?>"><?php endif; ?>
                        <?php if ($selected_trans_branch !== ''): ?><input type="hidden" name="trans_branch" value="<?= htmlspecialchars($selected_trans_branch) ?>"><?php endif; ?>
                    <i class="fa-solid fa-magnifying-glass position-absolute top-50 start-0 translate-middle-y ms-3 text-muted" style="z-index:5;"></i>
                    <input type="text"
                           id="patientSearchInput"
                           name="q"
                           value="<?= htmlspecialchars($search_raw) ?>"
                           class="form-control ps-5 <?= $search_raw !== '' ? 'pe-5' : '' ?> py-2 border-secondary-subtle rounded-3"
                           placeholder="Search by patient no. or exact full name...">
                    <?php if ($search_raw !== ''): ?>
                    <a href="?<?= http_build_query(array_filter(['branch' => $selected_branch, 'status' => $selected_status, 'category' => $selected_cat, 'trans_branch' => $selected_trans_branch])) ?>"
                        id="patientSearchClear"
                        title="Clear search"
                        class="position-absolute top-50 end-0 translate-middle-y me-3 text-muted"
                        style="z-index:5; line-height:0;">
                        <i class="fa-solid fa-circle-xmark"></i>
                    </a>
                    <?php endif; ?>
                </form>

                <div class="d-flex gap-2 flex-wrap">

                    <!-- New Record -->
                    <button class="btn px-3" type="button"
                            data-bs-toggle="modal" data-bs-target="#newRecordModal"
                            style="background-color:#90ee90;color:#000;border-color:#90ee90;"
                            onmouseover="this.style.backgroundColor='#76c976';this.style.borderColor='#76c976';"
                            onmouseout="this.style.backgroundColor='#90ee90';this.style.borderColor='#90ee90';">
                        <i class="fas fa-plus me-1"></i> New Record
                    </button>

                    <!-- Status Filter -->
                    <div class="dropdown">
                        <button class="btn dropdown-toggle px-3 <?= $selected_status !== '' ? 'btn-primary' : 'btn-outline-secondary bg-white text-dark border-secondary-subtle' ?>"
                                type="button" data-bs-toggle="dropdown">
                            <?= $selected_status !== '' ? htmlspecialchars($selected_status) : 'Status' ?>
                        </button>
                        <ul class="dropdown-menu">
                            <?php if ($selected_status !== ''): ?>
                            <li><a class="dropdown-item text-danger fw-semibold"
                                   href="?<?= http_build_query(array_filter(['branch' => $selected_branch, 'category' => $selected_cat, 'q' => $search_raw, 'trans_branch' => $selected_trans_branch])) ?>">
                                <i class="fa-solid fa-xmark me-2"></i>Clear</a></li>
                            <li><hr class="dropdown-divider"></li>
                            <?php endif; ?>
                            <?php foreach (['Ongoing','Completed','Incomplete'] as $s):
                                $qs = http_build_query(array_filter(['branch' => $selected_branch, 'category' => $selected_cat, 'q' => $search_raw, 'status' => $s, 'trans_branch' => $selected_trans_branch])); ?>
                            <li><a class="dropdown-item <?= $selected_status === $s ? 'active' : '' ?>" href="?<?= $qs ?>"><?= $s ?></a></li>
                            <?php endforeach; ?>
                        </ul>
                    </div>

                    <!-- Category Filter -->
                    <div class="dropdown">
                        <button class="btn dropdown-toggle px-3 <?= $selected_cat !== '' ? 'btn-primary' : 'btn-outline-secondary bg-white text-dark border-secondary-subtle' ?>"
                                type="button" data-bs-toggle="dropdown">
                            <?= $selected_cat !== '' ? 'Cat. ' . htmlspecialchars($selected_cat) : 'Category' ?>
                        </button>
                        <ul class="dropdown-menu">
                            <?php if ($selected_cat !== ''): ?>
                            <li><a class="dropdown-item text-danger fw-semibold"
                                   href="?<?= http_build_query(array_filter(['branch' => $selected_branch, 'status' => $selected_status, 'q' => $search_raw, 'trans_branch' => $selected_trans_branch])) ?>">
                                <i class="fa-solid fa-xmark me-2"></i>Clear</a></li>
                            <li><hr class="dropdown-divider"></li>
                            <?php endif; ?>
                            <?php foreach (['I','II','III','Booster'] as $c):
                                $qs = http_build_query(array_filter(['branch' => $selected_branch, 'status' => $selected_status, 'q' => $search_raw, 'category' => $c, 'trans_branch' => $selected_trans_branch])); ?>
                            <li><a class="dropdown-item <?= $selected_cat === $c ? 'active' : '' ?>" href="?<?= $qs ?>">Category <?= $c ?></a></li>
                            <?php endforeach; ?>
                        </ul>
                    </div>

                    <!-- Transferred Branch Filter -->
                    <div class="dropdown">
                        <button class="btn dropdown-toggle px-3 <?= $selected_trans_branch !== '' ? 'btn-primary' : 'btn-outline-secondary bg-white text-dark border-secondary-subtle' ?>"
                            type="button" data-bs-toggle="dropdown">
                            <i class="fa-solid fa-right-left me-1"></i><?= $selected_trans_branch !== '' ? htmlspecialchars($selected_trans_branch) : 'Transferred Branch' ?>
                        </button>
                        <ul class="dropdown-menu" style="max-height:320px; overflow-y:auto;">
                            <?php if ($selected_trans_branch !== ''): ?>
                            <li><a class="dropdown-item text-danger fw-semibold"
                                    href="?<?= http_build_query(array_filter(['branch' => $selected_branch, 'status' => $selected_status, 'category' => $selected_cat, 'q' => $search_raw])) ?>">
                                <i class="fa-solid fa-xmark me-2"></i>Clear Filter</a></li>
                            <li><hr class="dropdown-divider"></li>
                            <?php endif; ?>
                            <li><span class="dropdown-item disabled text-muted fw-bold" style="font-size:.8rem;">NCR</span></li>
                            <?php foreach ($ncr_branches as $b):
                                $qs = http_build_query(array_filter(['branch' => $selected_branch, 'status' => $selected_status, 'category' => $selected_cat, 'q' => $search_raw, 'trans_branch' => $b])); ?>
                            <li><a class="dropdown-item <?= $selected_trans_branch === $b ? 'active' : '' ?>" href="?<?= $qs ?>"><?= htmlspecialchars($b) ?></a></li>
                            <?php endforeach; ?>
                            <li><hr class="dropdown-divider my-1"></li>
                            <li><span class="dropdown-item disabled text-muted fw-bold" style="font-size:.8rem;">CAVITE</span></li>
                            <?php foreach ($cavite_branches as $b):
                                $qs = http_build_query(array_filter(['branch' => $selected_branch, 'status' => $selected_status, 'category' => $selected_cat, 'q' => $search_raw, 'trans_branch' => $b])); ?>
                            <li><a class="dropdown-item <?= $selected_trans_branch === $b ? 'active' : '' ?>" href="?<?= $qs ?>"><?= htmlspecialchars($b) ?></a></li>
                            <?php endforeach; ?>
                        </ul>
                    </div>

                    <!-- Branch Filter (SuperAdmin only) -->
                    <?php if ($is_super_admin): ?>
                    <div class="dropdown">
                        <button class="btn dropdown-toggle px-3 <?= $selected_branch !== '' ? 'btn-primary' : 'btn-outline-secondary bg-white text-dark border-secondary-subtle' ?>"
                                type="button" data-bs-toggle="dropdown">
                            <?= $selected_branch !== '' ? htmlspecialchars($selected_branch) : 'Branch' ?>
                        </button>
                        <ul class="dropdown-menu" style="max-height:320px; overflow-y:auto;">
                            <?php if ($selected_branch !== ''): ?>
                            <li><a class="dropdown-item text-danger fw-semibold"
                                   href="?<?= http_build_query(array_filter(['status' => $selected_status, 'category' => $selected_cat, 'q' => $search_raw, 'trans_branch' => $selected_trans_branch])) ?>">
                                <i class="fa-solid fa-xmark me-2"></i>Clear Filter</a></li>
                            <li><hr class="dropdown-divider"></li>
                            <?php endif; ?>
                            <li><span class="dropdown-item disabled text-muted fw-bold" style="font-size:.8rem;">NCR</span></li>
                            <?php foreach ($ncr_branches as $b):
                                $qs = http_build_query(array_filter(['status' => $selected_status, 'category' => $selected_cat, 'q' => $search_raw, 'branch' => $b])); ?>
                            <li><a class="dropdown-item <?= $selected_branch === $b ? 'active' : '' ?>" href="?<?= $qs ?>"><?= htmlspecialchars($b) ?></a></li>
                            <?php endforeach; ?>
                            <li><hr class="dropdown-divider my-1"></li>
                            <li><span class="dropdown-item disabled text-muted fw-bold" style="font-size:.8rem;">CAVITE</span></li>
                            <?php foreach ($cavite_branches as $b):
                                $qs = http_build_query(array_filter(['status' => $selected_status, 'category' => $selected_cat, 'q' => $search_raw, 'branch' => $b])); ?>
                            <li><a class="dropdown-item <?= $selected_branch === $b ? 'active' : '' ?>" href="?<?= $qs ?>"><?= htmlspecialchars($b) ?></a></li>
                            <?php endforeach; ?>
                        </ul>
                    </div>
                    <?php else: ?>
                    <span class="btn btn-outline-secondary bg-white text-dark border-secondary-subtle px-3 pe-none" style="cursor:default;">
                        <i class="fa-solid fa-map-marker-alt me-1 text-secondary"></i><?= htmlspecialchars($caller_branch) ?>
                    </span>
                    <?php endif; ?>

                    <!-- Delete Bulk Actions -->
                    <?php if ($can_delete): ?>
                    <div class="dropdown" id="bulkActionsDropdown">
                        <button class="btn btn-outline-secondary dropdown-toggle bg-white text-dark border-secondary-subtle px-3"
                                type="button" id="bulkActionsBtn" data-bs-toggle="dropdown" disabled>
                            Bulk Actions
                        </button>
                        <ul class="dropdown-menu">
                            <li>
                                <a class="dropdown-item text-danger" href="#" id="bulkDeletePatientsBtn">
                                    <i class="fa-solid fa-trash me-2"></i>With Selected
                                </a>
                            </li>
                        </ul>
                    </div>
                    <?php endif; ?>

                </div>
            </div>

            <!-- ── Records Table ──────────────────────────────────────────── -->
            <div class="card border-0 shadow-sm rounded-3 overflow-hidden">
                <div class="table-responsive">
                    <table class="table align-middle mb-0 custom-staff-table">
                        <thead>
                            <tr>
                                <?php if ($can_delete): ?>
                                <th scope="col" class="py-3 px-4" style="width:44px;">
                                    <input class="form-check-input" type="checkbox" id="selectAllPatientsCheckbox" title="Select all">
                                </th>
                                <?php endif; ?>
                                <th class="text-secondary fw-semibold py-3 <?= $can_delete ? '' : 'px-4' ?>">Patient No.</th>
                                <!-- <th class="text-secondary fw-semibold py-3 px-4">Patient No.</th> -->
                                <th class="text-secondary fw-semibold py-3">Patient Name</th>
                                <th class="text-secondary fw-semibold py-3">Date of Birth</th>
                                <th class="text-secondary fw-semibold py-3">Age</th>
                                <th class="text-secondary fw-semibold py-3">Branch</th>
                                <th class="text-secondary fw-semibold py-3">Transferred Branch</th>
                                <th class="text-secondary fw-semibold py-3">Category</th>
                                <th class="text-secondary fw-semibold py-3">Last Dose</th>
                                <th class="text-secondary fw-semibold py-3">Date of Exposure</th>
                                <th class="text-secondary fw-semibold py-3">Status</th>
                                <th class="text-secondary fw-semibold py-3 text-center">Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if (empty($paged_records)): ?>
                            <tr>
                                <td colspan="<?= $can_delete ? 12 : 11 ?>" class="p-0">
                                    <div class="d-flex flex-column justify-content-center align-items-center text-muted" style="height:180px;">
                                        <i class="fa-solid fa-folder-open fa-2x mb-2"></i>
                                        <?php if ($search_raw !== ''): ?>
                                            No records found for <strong><?= htmlspecialchars($search_raw) ?></strong>.
                                        <?php else: ?>
                                            No patient records yet. Click <strong>New Record</strong> to add one.
                                        <?php endif; ?>
                                    </div>
                                </td>
                            </tr>
                            <?php else: ?>
                            <?php foreach ($paged_records as $rec):
                                $statusClass = match($rec['record_status_dec']) {
                                    'Ongoing'    => 'badge-ongoing',
                                    'Completed'  => 'badge-completed',
                                    'Incomplete' => 'badge-incomplete',
                                    default      => 'bg-secondary-subtle text-secondary',
                                };
                                $catClass = match($rec['exp_category_dec']) {
                                    'I'       => 'badge-cat-i',
                                    'II'      => 'badge-cat-ii',
                                    'III'     => 'badge-cat-iii',
                                    'Booster' => 'badge-cat-booster',
                                    default   => 'bg-secondary-subtle text-secondary',
                                };
                            ?>
                            <tr class="patient-row <?= $rec['sched_flag'] ? 'sched-row-' . $rec['sched_flag']['type'] : '' ?>">
                                <?php if ($can_delete): ?>
                                <td class="px-4">
                                    <input class="form-check-input row-checkbox-patient" type="checkbox"
                                        value="<?= htmlspecialchars($rec['id']) ?>"
                                        data-name="<?= htmlspecialchars($rec['patient_name_dec']) ?>"
                                        data-patient-no="<?= htmlspecialchars($rec['patient_no']) ?>"
                                        aria-label="Select <?= htmlspecialchars($rec['patient_name_dec']) ?>">
                                </td>
                                <?php endif; ?>
                                <td class="<?= $can_delete ? '' : 'px-4' ?> fw-medium font-monospace"><?= htmlspecialchars($rec['patient_no']) ?></td>
                                <!-- <td class="px-4 fw-medium font-monospace"><?= htmlspecialchars($rec['patient_no']) ?></td> -->
                                <td class="fw-medium text-dark"><?= htmlspecialchars($rec['patient_name_dec']) ?></td>
                                <td class="small text-secondary"><?= htmlspecialchars($rec['dob_dec']) ?></td>
                                <td class="small text-secondary"><?php $a = calcAge($rec['dob_dec']); echo $a . ($a === 1 ? ' yr' : ' yrs'); ?></td>
                                <td class="text-wrap" style="max-width:180px;"><?= htmlspecialchars($rec['initial_branch_dec']) ?></td>
                                <td class="small text-secondary" style="max-width:180px;">
                                    <?php if ($rec['transferred_branch_dec'] !== ''): ?>
                                        <?= htmlspecialchars($rec['transferred_branch_dec']) ?>
                                    <?php else: ?>
                                        <span class="text-muted">—</span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <span class="badge rounded-pill px-2 py-1 <?= $catClass ?>">
                                        Cat. <?= htmlspecialchars($rec['exp_category_dec']) ?>
                                    </span>
                                </td>
                                <td class="small text-secondary">
                                    <?php if ($rec['last_dose'] !== '—'): ?>
                                        <div class="fw-medium"><?= htmlspecialchars($rec['last_dose']) ?></div>
                                        <div class="text-muted" style="font-size:.75rem;"><?= htmlspecialchars($rec['last_dose_date']) ?></div>
                                    <?php else: ?>
                                        —
                                    <?php endif; ?>
                                </td>
                                <td class="small text-secondary"><?= $rec['date_exposure_dec'] !== '' ? htmlspecialchars($rec['date_exposure_dec']) : '—' ?></td>
                                <td>
                                    <span class="badge rounded-pill px-2 py-1 <?= $statusClass ?>">
                                        <?= htmlspecialchars($rec['record_status_dec']) ?>
                                    </span>
                                    <?php if ($rec['sched_flag']): $sf = $rec['sched_flag']; ?>
                                    <div class="mt-1">
                                        <span class="badge rounded-pill px-2 py-1 badge-sched-<?= $sf['type'] ?>"
                                              title="Expected date: <?= htmlspecialchars($sf['due']) ?>">
                                            <i class="fa-solid <?= $sf['type'] === 'red' ? 'fa-circle-exclamation' : 'fa-clock' ?> me-1"></i><?= htmlspecialchars($sf['text']) ?>
                                        </span>
                                    </div>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <div class="d-flex justify-content-center gap-3 fs-5 text-secondary">
                                        <?php if ($rec['has_account']): ?>
                                        <a href="#" class="text-muted" title="Update patient account credentials"
                                            data-bs-toggle="modal" data-bs-target="#updateAccountModal"
                                            data-patient-no="<?= htmlspecialchars($rec['patient_no']) ?>"
                                            data-username="<?= htmlspecialchars($rec['acct_username'] ?? '') ?>"
                                            data-name="<?= htmlspecialchars($rec['patient_name_dec']) ?>"
                                            style="margin-top:2px;width:24px;height:24px;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;text-decoration:none;">
                                            <i class="fa-solid fa-user-gear me-2"></i>
                                        </a>
                                        <?php endif; ?>
                                        <!-- View -->
                                        <a href="#" class="text-secondary link-dark" title="View record"
                                            data-bs-toggle="modal" data-bs-target="#viewRecordModal"
                                            data-record-id="<?= htmlspecialchars($rec['id']) ?>"
                                            data-patient-no="<?= htmlspecialchars($rec['patient_no']) ?>"
                                            data-name="<?= htmlspecialchars($rec['patient_name_dec']) ?>"
                                            data-status="<?= htmlspecialchars($rec['record_status_dec']) ?>"
                                            data-category="<?= htmlspecialchars($rec['exp_category_dec']) ?>"
                                            data-branch="<?= htmlspecialchars($rec['initial_branch_dec']) ?>"
                                            data-transferred-branch="<?= htmlspecialchars($rec['transferred_branch_dec']) ?>"
                                            data-exposure="<?= htmlspecialchars($rec['date_exposure_dec'] !== '' ? $rec['date_exposure_dec'] : '') ?>"
                                            data-name-idx="<?= htmlspecialchars(BlindIndex::of($rec['patient_name_dec'], 'full_name')) ?>"
                                            data-photo="<?= htmlspecialchars($rec['profile_url'] ?? '') ?>">
                                            <i class="fa-regular fa-eye"></i>
                                        </a>
                                        <!-- Edit -->
                                        <a href="#" class="text-secondary link-dark" title="Edit record"
                                           data-bs-toggle="modal" data-bs-target="#newRecordModal"
                                           data-mode="edit"
                                           data-record-id="<?= htmlspecialchars($rec['id']) ?>"
                                           data-patient-no="<?= htmlspecialchars($rec['patient_no']) ?>"
                                           data-name="<?= htmlspecialchars($rec['patient_name_dec']) ?>">
                                            <i class="fa-regular fa-pen-to-square"></i>
                                        </a>
                                        <!-- Delete -->
                                         <?php if ($can_delete): ?>
                                        <a href="#" class="text-danger" title="Delete record"
                                           data-bs-toggle="modal" data-bs-target="#deleteRecordModal"
                                           data-record-id="<?= htmlspecialchars($rec['id']) ?>"
                                           data-patient-no="<?= htmlspecialchars($rec['patient_no']) ?>"
                                           data-name="<?= htmlspecialchars($rec['patient_name_dec']) ?>">
                                            <i class="fa-regular fa-trash-can"></i>
                                        </a>
                                        <?php endif; ?>
                                    </div>
                                </td>
                            </tr>
                            <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>

                <!-- Pagination -->
                <?php if ($total_pages > 1):
                    $qp = array_filter(['branch' => $selected_branch, 'status' => $selected_status, 'category' => $selected_cat, 'q' => $search_raw, 'trans_branch' => $selected_trans_branch]); ?>
                <div class="d-flex flex-column align-items-center gap-2 py-3">
                    <span class="text-muted small" style="margin:auto;">
                        Showing <?= number_format(($page - 1) * $per_page + 1) ?>–<?= number_format(min($page * $per_page, $total_records)) ?>
                        of <?= number_format($total_records) ?> records
                    </span>
                    <ul class="pagination pagination-sm mb-0">
                        <li class="page-item <?= $page <= 1 ? 'disabled' : '' ?>">
                            <a class="page-link rounded-start-3" href="<?= pageUrl2($page - 1, $qp) ?>" aria-label="Previous">
                                <i class="fa-solid fa-chevron-left fa-xs"></i>
                            </a>
                        </li>
                        <?php
                        $win = 2; $st = max(1,$page-$win); $en = min($total_pages,$page+$win);
                        if ($st > 1): ?><li class="page-item"><a class="page-link" href="<?= pageUrl2(1,$qp) ?>">1</a></li>
                            <?php if ($st > 2): ?><li class="page-item disabled"><span class="page-link">…</span></li><?php endif; ?>
                        <?php endif; ?>
                        <?php for ($i=$st; $i<=$en; $i++): ?>
                        <li class="page-item <?= $i===$page?'active':'' ?>"><a class="page-link" href="<?= pageUrl2($i,$qp) ?>"><?= $i ?></a></li>
                        <?php endfor; ?>
                        <?php if ($en < $total_pages): ?>
                            <?php if ($en < $total_pages-1): ?><li class="page-item disabled"><span class="page-link">…</span></li><?php endif; ?>
                            <li class="page-item"><a class="page-link" href="<?= pageUrl2($total_pages,$qp) ?>"><?= $total_pages ?></a></li>
                        <?php endif; ?>
                        <li class="page-item <?= $page>=$total_pages?'disabled':'' ?>">
                            <a class="page-link rounded-end-3" href="<?= pageUrl2($page+1,$qp) ?>" aria-label="Next">
                                <i class="fa-solid fa-chevron-right fa-xs"></i>
                            </a>
                        </li>
                    </ul>
                </div>
                <?php endif; ?>
            </div>

        </div><!-- /container-fluid -->
    </div><!-- /main-wrapper -->

    <!-- ════════════════════════════════════════════════════════════════════════
        UPDATE PATIENT ACCOUNT MODAL
    ═══════════════════════════════════════════════════════════════════════════ -->
    <div class="modal fade" id="updateAccountModal" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content border-0 shadow rounded-4">
                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark">
                        <i class="fa-solid fa-user-gear me-2"></i>Update Portal Account
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <form method="post" action="record_handler.php" id="updateAccountForm">
                    <input type="hidden" name="action" value="update_patient_account">
                    <input type="hidden" name="acct_patient_no" id="acct_patient_no" value="">
                    <div class="modal-body px-4 py-3">
                        <p class="text-muted small mb-3">
                            Account for <strong id="acct_patient_name">—</strong>
                            (<span class="font-monospace" id="acct_patient_no_display">—</span>)
                        </p>
                        <div class="mb-3">
                            <label class="form-label small text-secondary fw-semibold">Username <span class="text-danger">*</span></label>
                            <input type="text" name="acct_username" id="acct_username" class="form-control" required>
                        </div>
                        <div class="mb-3">
                            <label class="form-label small text-secondary fw-semibold">New Password</label>
                            <input type="password" name="acct_password" id="acct_password" class="form-control"
                                placeholder="Leave blank to keep current password" minlength="8" autocomplete="new-password">
                        </div>
                        <div class="mb-1">
                            <label class="form-label small text-secondary fw-semibold">Confirm New Password</label>
                            <input type="password" name="acct_password_confirm" id="acct_password_confirm" class="form-control"
                                placeholder="Re-enter new password" minlength="8" autocomplete="new-password">
                        </div>
                        <div id="acctPasswordError" class="text-danger small mt-1" style="display:none;">Passwords do not match.</div>
                    </div>
                    <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                        <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                        <button type="submit" class="btn btn-primary rounded-3 px-4 py-2 fw-medium" id="updateAccountBtn">
                            <i class="fa-solid fa-floppy-disk me-2"></i>Save Changes
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <!-- ════════════════════════════════════════════════════════════════════════
         NEW / EDIT PATIENT RECORD MODAL
    ═══════════════════════════════════════════════════════════════════════════ -->
    <div class="modal fade" id="newRecordModal" tabindex="-1" aria-labelledby="newRecordModalLabel" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered modal-xl">
            <div class="modal-content border-0 shadow rounded-4">

                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark" id="newRecordModalLabel">
                        <i class="fa-solid fa-file-medical me-2 text-primary"></i>
                        <span id="modalRecordTitle">New Patient Record</span>
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>

                <div class="modal-body px-4 py-4">
                    <form id="patientRecordForm" method="post" action="record_handler.php" novalidate>
                        <input type="hidden" name="action"     id="formAction" value="save_record">
                        <input type="hidden" name="record_id"  id="hiddenRecordId"  value="">
                        <input type="hidden" name="patient_no" id="hiddenPatientNo" value="">

                        <!-- ── Existing Patient Banner ────────────────────── -->
                        <div id="existingPatientBanner" class="alert border-0 rounded-3 mb-3 p-0" style="display:none;">
                            <div class="d-flex align-items-start gap-3 p-3 bg-primary bg-opacity-10 rounded-3 border border-primary border-opacity-25">
                                <i class="fa-solid fa-user-check fa-lg text-primary mt-1 flex-shrink-0"></i>
                                <div class="flex-grow-1">
                                    <div class="fw-semibold text-primary mb-1">
                                        Returning Patient — <span id="bannerPatientNo" class="font-monospace"></span>
                                    </div>
                                    <div class="text-dark small mb-2">
                                        A record already exists for this patient. Patient No. will be reused.
                                        Previous vaccinations:
                                    </div>
                                    <!-- History vaccinations list -->
                                    <div id="historyVaccinationsList" class="d-flex flex-wrap gap-2"></div>
                                </div>
                                <button type="button" class="btn-close btn-close-sm" id="clearPatientLookup" title="Start as new patient"></button>
                            </div>
                        </div>

                        <div id="patientMatchPanel" class="border border-warning-subtle bg-warning-subtle rounded-3 p-3 mb-3" style="display:none;">
                            <div class="fw-semibold mb-1"><i class="fa-solid fa-users me-1"></i>Patients with this name already exist</div>
                            <div class="small text-muted mb-2">Check the date of birth to confirm whether this is the same person.</div>
                            <div id="patientMatchList" class="d-flex flex-column gap-2"></div>
                            <button type="button" class="btn btn-sm btn-outline-secondary mt-2" id="matchNewPatientBtn">
                                <i class="fa-solid fa-user-plus me-1"></i>None of these: register as a different person
                            </button>
                        </div>

                        <!-- ── Booster History ────────────────────────────── -->
                        <div class="card border-0 shadow-sm mb-4" id="boosterHistorySection" style="display:none;">
                            <div class="card-body">
                                <h5 class="card-title fw-bold text-dark mb-3 border-bottom pb-2">
                                    <i class="fa-solid fa-clock-rotate-left me-2"></i>Previous Vaccination History
                                </h5>
                                <div class="row g-3">
                                    <div class="col-md-6">
                                        <label class="form-label">Last ARV Date <span class="text-danger">*</span></label>
                                        <input type="date" name="last_arv_date" id="lastArvDateInput"
                                            class="form-control" data-conditional-required required>
                                        <div class="invalid-feedback">Last ARV date is required for a booster.</div>
                                    </div>
                                    <div class="col-md-6">
                                        <label class="form-label">Previous ARV Brand <span class="text-danger">*</span></label>
                                        <input type="text" name="prev_arv_brand" id="prevArvBrandInput"
                                            class="form-control" placeholder="e.g. Verorab"
                                            data-conditional-required required>
                                        <div class="invalid-feedback">Previous ARV brand is required for a booster.</div>
                                    </div>
                                </div>
                            </div>
                        </div>

                        <!-- ── Patient Info ───────────────────────────────── -->
                        <div class="card border-0 shadow-sm mb-4">
                            <div class="card-body">
                                <h5 class="card-title fw-bold text-dark mb-3 border-bottom pb-2">
                                    <i class="fa-solid fa-user me-2 text-secondary"></i>Patient Information
                                </h5>
                                <div class="row g-3">
                                <div class="col-md-4">
                                    <label class="form-label small text-secondary fw-semibold">Patient No.</label>
                                    <div class="input-group">
                                        <input type="text" id="patientNoDisplay" class="form-control bg-light font-monospace" readonly placeholder="Generating…">
                                        <span class="input-group-text small" id="patientNoBadge">New</span>
                                    </div>
                                    <div class="form-text">Unique ID. Patients with the same name get different numbers.</div>
                                </div>
                                <div class="col-md-8">
                                    <label class="form-label small text-secondary fw-semibold">
                                        Full Name <span class="text-danger">*</span>
                                    </label>
                                    <div class="input-group">
                                        <input type="text" name="patient_name" id="patientNameInput"
                                            class="form-control bg-light" placeholder="e.g., Juan Dela Cruz"
                                            required autocomplete="off" maxlength="100">
                                        <button type="button" id="lookupPatientBtn" class="btn btn-outline-secondary" title="Search existing patient">
                                            <i class="fa-solid fa-magnifying-glass" id="lookupIcon"></i>
                                        </button>
                                        <div class="invalid-feedback" id="nameError">Full name is required.</div>
                                    </div>
                                    <div class="form-text text-muted" id="lookupHint">
                                        Type a name and click <i class="fa-solid fa-magnifying-glass fa-xs"></i> to find an existing patient.
                                    </div>
                                </div>
                                <div class="col-md-3">
                                    <label class="form-label small text-secondary fw-semibold">Date of Birth <span class="text-danger">*</span></label>
                                    <input type="date" name="dob" id="dobInput" class="form-control bg-light" required>
                                    <div class="invalid-feedback">Date of birth is required.</div>
                                </div>
                                <div class="col-md-2">
                                    <label class="form-label small text-secondary fw-semibold">Age <span class="text-danger">*</span></label>
                                    <input type="text" id="ageDisplay" class="form-control bg-light" placeholder="—" readonly required>
                                    <div id="ageError" class="text-danger small mt-1" style="display:none;">Age could not be determined — check date of birth.</div>
                                </div>
                                <div class="col-md-2">
                                    <label class="form-label small text-secondary fw-semibold">Gender <span class="text-danger">*</span></label>
                                    <select name="gender" id="genderSelect" class="form-select bg-light" required>
                                        <option value="" disabled selected>—</option>
                                        <option>Male</option>
                                        <option>Female</option>
                                    </select>
                                    <div class="invalid-feedback">Gender is required.</div>
                                </div>
                                <div class="col-md-5">
                                    <label class="form-label small text-secondary fw-semibold">Contact Number <span class="text-danger">*</span></label>
                                    <div class="input-group">
                                        <span class="input-group-text bg-light border-secondary-subtle fw-medium text-dark rounded-start-3" style="letter-spacing:.03em;">+63 9</span>
                                        <input type="text"
                                            class="form-control rounded-end-3 bg-light"
                                            id="patient_contact_display"
                                            placeholder="XX XXX XXXX"
                                            maxlength="11"
                                            autocomplete="tel"
                                            inputmode="numeric"
                                            required>
                                        </div>
                                        <div id="contactError" class="text-danger small mt-1" style="display:none;">Contact number is required (9 digits).</div>
                                        <input type="hidden" id="patient_contact" name="contact">
                                    </div>
                                    <div class="col-md-7">
                                        <label class="form-label small text-secondary fw-semibold">Address <span class="text-danger">*</span></label>
                                        <input type="text" name="address" id="addressInput" class="form-control bg-light" placeholder="House No., Street, Barangay, City" required>
                                        <div class="invalid-feedback">Address is required.</div>
                                    </div>
                                    <div class="col-md-5">
                                        <label class="form-label small text-secondary fw-semibold">Email Address <span class="text-danger">*</span></label>
                                        <input type="email" name="email" id="emailInput" class="form-control bg-light" placeholder="e.g., juan.delacruz@email.com" required>
                                        <div class="invalid-feedback">A valid email address is required.</div>
                                    </div>
                                    <div class="col-md-4">
                                        <label class="form-label small text-secondary fw-semibold">Initial Branch <span class="text-danger">*</span></label>
                                        <select name="initial_branch" class="form-select bg-light" required>
                                            <option value="" disabled selected>— Select Branch —</option>
                                            <optgroup label="NCR">
                                                <?php foreach ($ncr_branches as $b): ?>
                                                <option value="<?= htmlspecialchars($b) ?>" <?= (!$is_super_admin && $b === $caller_branch) ? 'selected' : '' ?>>
                                                    <?= htmlspecialchars($b) ?>
                                                </option>
                                                <?php endforeach; ?>
                                            </optgroup>
                                            <optgroup label="CAVITE">
                                                <?php foreach ($cavite_branches as $b): ?>
                                                <option value="<?= htmlspecialchars($b) ?>"><?= htmlspecialchars($b) ?></option>
                                                <?php endforeach; ?>
                                            </optgroup>
                                        </select>
                                    </div>
                                    <div class="col-md-3">
                                        <label class="form-label small text-secondary fw-semibold">Transferred Branch</label>
                                        <!-- <select name="transferred_branch" class="form-select bg-light"> -->
                                        <select name="transferred_branch" id="transferredBranchSelect" class="form-select bg-light">
                                            <option value="">— None —</option>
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
                                    </div>
                                </div>
                            </div>
                        </div>

                        <!-- ── Main Row ───────────────────────────────────── -->
                        <div class="row g-4">

                            <!-- LEFT -->
                            <div class="col-lg-7">

                                <!-- Biting Incident -->
                                <div class="card border-0 shadow-sm mb-4">
                                    <div class="card-body">
                                        <h5 class="card-title fw-bold text-dark mb-3 border-bottom pb-2">
                                            <i class="fa-solid fa-triangle-exclamation text-warning me-2"></i>History of Biting Incident
                                        </h5>
                                        <div class="row g-3">
                                            <div class="col-md-6">
                                                <label class="form-label small text-secondary fw-semibold">Date of Exposure <span class="text-danger">*</span></label>
                                                <input type="date" name="date_exposure" class="form-control bg-light" required>
                                                <div class="invalid-feedback">Date of exposure is required.</div>
                                            </div>
                                            <div class="col-md-6">
                                                <label class="form-label small text-secondary fw-semibold">Place of Exposure <span class="text-danger">*</span></label>
                                                <input type="text" name="place_exposure" class="form-control bg-light" placeholder="Address / Location" required>
                                                <div class="invalid-feedback">Place of exposure is required.</div>
                                            </div>
                                            <div class="col-md-6">
                                                <label class="form-label small text-secondary fw-semibold">Type of Exposure <span class="text-danger">*</span></label>
                                                <input type="text" name="type_exposure" class="form-control bg-light" placeholder="e.g., Bite, Scratch, Lick" required>
                                                <div class="invalid-feedback">Type of exposure is required.</div>
                                            </div>
                                            <div class="col-md-6">
                                                <label class="form-label small text-secondary fw-semibold">Source of Exposure <span class="text-danger">*</span></label>
                                                <input type="text" name="source_exposure" class="form-control bg-light" placeholder="e.g., Stray Dog, Cat" required>
                                                <div class="invalid-feedback">Source of exposure is required.</div>
                                            </div>
                                            <div class="col-md-6">
                                            <label class="form-label small text-secondary fw-semibold">Bite / Scratch Location <span class="text-danger">*</span></label>
                                                <input type="text" name="bite_location" class="form-control bg-light" placeholder="Right Arm, Left Leg, Face, etc." required>
                                                <div class="invalid-feedback">Bite/scratch location is required.</div>
                                            </div>
                                        </div>
                                        <div class="row g-3 mt-2">
                                            <div class="col-md-6">
                                                <label class="form-label d-block small text-secondary fw-semibold mb-2">Exposure Category <span class="text-danger">*</span></label>
                                                    <div id="catGroup">
                                                    <div class="form-check form-check-inline">
                                                        <input class="form-check-input" type="radio" name="expCategory" id="catI" value="I" required>
                                                        <label class="form-check-label small" for="catI">I</label>
                                                    </div>
                                                    <div class="form-check form-check-inline">
                                                        <input class="form-check-input" type="radio" name="expCategory" id="catII" value="II" required>
                                                        <label class="form-check-label small" for="catII">II</label>
                                                    </div>
                                                    <div class="form-check form-check-inline">
                                                        <input class="form-check-input" type="radio" name="expCategory" id="catIII" value="III" required>
                                                        <label class="form-check-label small" for="catIII">III</label>
                                                    </div>
                                                    <div class="form-check form-check-inline">
                                                        <input class="form-check-input" type="radio" name="expCategory" id="catBooster" value="Booster" required>
                                                        <label class="form-check-label small" for="catBooster">Booster</label>
                                                    </div>
                                                </div>
                                                <div id="catCategoryError" class="text-danger small mt-1" style="display:none;">Please select an exposure category.</div>
                                                </div>
                                                <div class="col-md-6">
                                                    <label class="form-label d-block small text-secondary fw-semibold mb-2">Prophylaxis Designation <span class="text-danger">*</span></label>
                                                    <div id="proGroup">
                                                    <div class="form-check form-check-inline">
                                                        <input class="form-check-input" type="radio" name="proDesignation" id="proPEP" value="PEP" required>
                                                        <label class="form-check-label small" for="proPEP">PEP</label>
                                                    </div>
                                                    <div class="form-check form-check-inline">
                                                        <input class="form-check-input" type="radio" name="proDesignation" id="proPREP" value="PREP" required>
                                                        <label class="form-check-label small" for="proPREP">PREP</label>
                                                    </div>
                                                    <div class="form-check form-check-inline">
                                                        <input class="form-check-input" type="radio" name="proDesignation" id="proBooster" value="Booster" required>
                                                        <label class="form-check-label small" for="proBooster">Booster</label>
                                                    </div>
                                                </div>
                                                <div id="proDesignationError" class="text-danger small mt-1" style="display:none;">Please select a prophylaxis designation.</div>
                                            </div>
                                        </div>
                                    </div>
                                </div>

                                <!-- Co-Administered Biologics -->
                                <div class="card border-0 shadow-sm mb-4">
                                    <div class="card-body">
                                        <h5 class="card-title fw-bold text-dark mb-3 border-bottom pb-2">
                                            <i class="fa-solid fa-syringe text-primary me-2"></i>Co-Administered Biologics
                                        </h5>
                                        <!-- Tetanus / TIG -->
                                        <div class="bg-light p-3 rounded mb-3 border border-light-subtle">
                                            <h6 class="text-secondary fw-bold small text-uppercase mb-2">Tetanus Toxoid &amp; TIG</h6>
                                            <div class="row g-2">
                                                <div class="col-md-4">
                                                    <input type="date" name="tig_date" class="form-control form-control-sm bg-white" required>
                                                    <div class="invalid-feedback">TIG date is required.</div>
                                                </div>
                                                <div class="col-md-4">
                                                    <input type="text" name="tig_site" class="form-control form-control-sm bg-white" placeholder="Site Injection" required>
                                                    <div class="invalid-feedback">TIG injection site is required.</div>
                                                </div>
                                                <div class="col-md-4">
                                                    <select name="tig_type" class="form-select form-select-sm bg-white" required>
                                                        <option value="" disabled selected>Select TIG Type</option>
                                                        <option>Tetagram</option>
                                                        <option>ATS</option>
                                                        <option>Serotet</option>
                                                    </select>
                                                    <div class="invalid-feedback">TIG type is required.</div>
                                                </div>
                                            </div>
                                        </div>
                                        <!-- RIG -->
                                        <div class="bg-light p-3 rounded border border-light-subtle" id="rigSection" style="display:none;">
                                            <h6 class="text-secondary fw-bold small text-uppercase mb-2">Rabies Immune Globulin (RIG)</h6>
                                            <div class="d-flex flex-wrap gap-3 mb-2 align-items-center">
                                                <div id="rigTypeGroup" class="d-flex gap-3">
                                                    <div class="form-check form-check-inline mb-0">
                                                    <input class="form-check-input" type="radio" name="rigType" id="hrig" value="HRIG" required data-conditional-required>
                                                    <label class="form-check-label small" for="hrig">HRIG</label>
                                                </div>
                                                <div class="form-check form-check-inline mb-0">
                                                    <input class="form-check-input" type="radio" name="rigType" id="erig" value="ERIG" required data-conditional-required>
                                                    <label class="form-check-label small" for="erig">ERIG</label>
                                                </div>
                                                </div>
                                                <div class="vr my-1 text-secondary opacity-25"></div>
                                                <div class="form-check mb-0">
                                                    <input class="form-check-input" type="checkbox" name="wound_infilt" id="woundInfilt">
                                                    <label class="form-check-label small" for="woundInfilt">Wound Infiltration</label>
                                                </div>
                                                <div class="form-check mb-0">
                                                    <input class="form-check-input" type="checkbox" name="weight_based" id="weightBased">
                                                    <label class="form-check-label small" for="weightBased">Weight-based</label>
                                                </div>
                                            </div>
                                            <div id="rigTypeError" class="text-danger small mb-2" style="display:none;">Please select a RIG type (HRIG or ERIG).</div>
                                            <div class="row g-2">
                                                <div class="col-md-6">
                                                    <input type="text" name="erig_dosage" class="form-control form-control-sm bg-white" placeholder="ERIG Dosage (ml)" required data-conditional-required>
                                                    <div class="invalid-feedback">Dosage is required.</div>
                                                </div>
                                                <div class="col-md-6">
                                                    <input type="text" name="rig_administered_by" class="form-control form-control-sm bg-white" placeholder="Administered By" required data-conditional-required>
                                                    <div class="invalid-feedback">Administered By is required.</div>
                                                </div>
                                            </div>
                                        </div>
                                        
                                    </div>
                                </div>

                            </div><!-- /col-lg-7 -->

                            <!-- RIGHT: Vaccination Track -->
                            <div class="col-lg-5">
                                <div class="card border-0 shadow-sm h-100" id="vaccinationSection">
                                    <div class="card-body">
                                        <h5 class="card-title fw-bold text-dark mb-4 border-bottom pb-2">
                                            <i class="fa-solid fa-calendar-days text-success me-2"></i>Anti-Rabies Vaccination Track
                                        </h5>
                                        <div id="stockValidationAlert" class="alert alert-danger py-2 px-3 small mb-3" style="display:none;"></div>
                                        <div class="vax-timeline position-relative">

                                            <div class="mb-4 position-relative" id="doseDay0">
                                                <div class="fw-bold text-dark small mb-1">Day 0 Dosage</div>
                                                <div class="row g-2">
                                                    <div class="col-6"><input type="date" name="dose_day0_date" class="form-control form-control-sm"></div>
                                                    <div class="col-6"><select name="dose_day0_site" class="form-select form-select-sm dose-site-select"></select></div>
                                                    <div class="col-md-8"><select name="dose_day0_brand" class="form-select form-select-sm"><?= $arv_brand_opts ?></select></div>
                                                    <div class="col-md-4">
                                                        <div class="input-group input-group-sm">
                                                            <span class="input-group-text px-2" title="Stock quantity to deduct"><i class="fa-solid fa-vial fa-xs"></i></span>
                                                            <input type="number" name="dose_day0_qty" class="form-control form-control-sm" placeholder="0" min="0" step="1" title="Stock quantity to use">
                                                        </div>
                                                    </div>
                                                </div>
                                            </div>

                                            <div class="mb-4 position-relative" id="doseDay3">
                                                <div class="fw-bold text-dark small mb-1">Day 3 Dosage</div>
                                                <div class="row g-2">
                                                    <div class="col-6"><input type="date" name="dose_day3_date" class="form-control form-control-sm"></div>
                                                    <div class="col-6"><select name="dose_day3_site" class="form-select form-select-sm dose-site-select"></select></div>
                                                    <div class="col-md-8"><select name="dose_day3_brand" class="form-select form-select-sm"><?= $arv_brand_opts ?></select></div>
                                                    <div class="col-md-4">
                                                        <div class="input-group input-group-sm">
                                                            <span class="input-group-text px-2" title="Stock quantity to deduct"><i class="fa-solid fa-vial fa-xs"></i></span>
                                                            <input type="number" name="dose_day3_qty" class="form-control form-control-sm" placeholder="0" min="0" step="1" title="Stock quantity to use">
                                                        </div>
                                                    </div>
                                                </div>
                                            </div>

                                            <div class="mb-4 position-relative" id="doseDay7">
                                                <div class="fw-bold text-dark small mb-1">Day 7 Dosage</div>
                                                <div class="row g-2">
                                                    <div class="col-6"><input type="date" name="dose_day7_date" class="form-control form-control-sm"></div>
                                                    <div class="col-6"><select name="dose_day7_site" class="form-select form-select-sm dose-site-select"></select></div>
                                                    <div class="col-md-8"><select name="dose_day7_brand" class="form-select form-select-sm"><?= $arv_brand_opts ?></select></div>
                                                    <div class="col-md-4">
                                                        <div class="input-group input-group-sm">
                                                            <span class="input-group-text px-2" title="Stock quantity to deduct"><i class="fa-solid fa-vial fa-xs"></i></span>
                                                            <input type="number" name="dose_day7_qty" class="form-control form-control-sm" placeholder="0" min="0" step="1" title="Stock quantity to use">
                                                        </div>
                                                    </div>
                                                </div>
                                            </div>

                                            <div class="mb-4 position-relative" id="doseDay21">
                                                <div class="fw-bold text-dark small mb-1">Day 21 / 28 Dosage</div>
                                                <div class="row g-2">
                                                    <div class="col-6"><input type="date" name="dose_day21_date" class="form-control form-control-sm"></div>
                                                    <div class="col-6"><select name="dose_day21_site" class="form-select form-select-sm dose-site-select"></select></div>
                                                    <div class="col-md-8"><select name="dose_day21_brand" class="form-select form-select-sm"><?= $arv_brand_opts ?></select></div>
                                                    <div class="col-md-4">
                                                        <div class="input-group input-group-sm">
                                                            <span class="input-group-text px-2" title="Stock quantity to deduct"><i class="fa-solid fa-vial fa-xs"></i></span>
                                                            <input type="number" name="dose_day21_qty" class="form-control form-control-sm" placeholder="0" min="0" step="1" title="Stock quantity to use">
                                                        </div>
                                                    </div>
                                                </div>
                                            </div>

                                        </div>
                                    </div>
                                </div>
                            </div><!-- /col-lg-5 -->

                        </div><!-- /row -->

                        <!-- ── Footer ─────────────────────────────────────── -->
                        <div class="card border-0 shadow-sm mt-4">
                            <div class="card-body">
                                <div class="row g-3 align-items-end">
                                    <div class="col-md-3">
                                        <label class="form-label small text-secondary fw-semibold">Record Status</label>
                                        <!-- <select name="record_status" class="form-select bg-light"> -->
                                        <select name="record_status" id="recordStatusSelect" class="form-select bg-light">
                                            <option value="Ongoing" selected>🟡 Ongoing</option>
                                            <option value="Completed">🟢 Completed</option>
                                            <option value="Incomplete">🔴 Incomplete</option>
                                        </select>
                                    </div>
                                    <div class="col-md-3">
                                        <label class="form-label small text-secondary fw-semibold">Animal Status (14 days)</label>
                                        <!-- <select name="animal_status" class="form-select bg-light"> -->
                                        <select name="animal_status" id="animalStatusSelect" class="form-select bg-light">
                                            <option>Alive and Healthy</option>
                                            <option>Signs of Rabies / Deceased</option>
                                            <option>Lost / Unknown</option>
                                        </select>
                                    </div>
                                    <div class="col-md-6">
                                        <label class="form-label small text-secondary fw-semibold">Clinical Remarks / Notes</label>
                                        <!-- <input type="text" name="remarks" class="form-control bg-light" placeholder="Enter patient clinical notes and observations..."> -->
                                        <input type="text" name="remarks" id="remarksInput" class="form-control bg-light" placeholder="Enter patient clinical notes and observations...">
                                    </div>
                                </div>
                            </div>
                        </div>

                    </form>
                </div><!-- /modal-body -->
            
                <div class="modal-footer border-top-0 px-4 pb-4 pt-2 gap-2">
                    <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" form="patientRecordForm" class="btn btn-primary rounded-3 px-4 py-2 fw-medium" id="saveRecordBtn">
                        <i class="fa-solid fa-floppy-disk me-2"></i>Save Record
                    </button>
                </div>

            </div>
        </div>
    </div><!-- /newRecordModal -->


    <!-- ════════════════════════════════════════════════════════════════════════
         VIEW RECORD MODAL — with History tab
    ═══════════════════════════════════════════════════════════════════════════ -->
    <div class="modal fade" id="viewRecordModal" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered modal-lg">
            <div class="modal-content border-0 shadow rounded-4">
                    <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                        <div class="d-flex align-items-center gap-3">
                            <div class="profile-img-wrapper" id="vr-photo-wrapper" style="cursor:default;">
                                <div class="profile-img-fallback-bg">
                                    <i class="fa-solid fa-user-tie fs-4 text-secondary profile-img-icon-fallback"></i>
                                </div>
                            </div>
                            <div>
                                <h5 class="modal-title fw-bold text-dark mb-0" id="vr-name">—</h5>
                                <small class="text-muted font-monospace" id="vr-patient-no">—</small>
                            </div>
                        </div>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                <div class="modal-body px-4 py-3">

                    <!-- Tabs -->
                    <ul class="nav nav-tabs mb-3" id="viewRecordTabs">
                        <li class="nav-item">
                            <button class="nav-link active" data-bs-toggle="tab" data-bs-target="#tab-current">
                                <i class="fa-solid fa-file-medical me-1"></i>Current Record
                            </button>
                        </li>
                        <li class="nav-item">
                            <button class="nav-link" data-bs-toggle="tab" data-bs-target="#tab-history">
                                <i class="fa-solid fa-clock-rotate-left me-1"></i>
                                History <span class="badge bg-secondary ms-1" id="historyCountBadge">0</span>
                            </button>
                        </li>
                    </ul>

                    <div class="tab-content">
                        <!-- Current Record Tab -->
                        <div class="tab-pane fade show active" id="tab-current">
                            <div class="row g-3">
                                <div class="col-6">
                                    <span class="text-secondary small fw-semibold text-uppercase d-block mb-1">Status</span>
                                    <span id="vr-status" class="badge rounded-pill px-2 py-1">—</span>
                                </div>
                                <div class="col-6">
                                    <span class="text-secondary small fw-semibold text-uppercase d-block mb-1">Category</span>
                                    <span id="vr-category" class="badge rounded-pill px-2 py-1">—</span>
                                </div>
                                <div class="col-6">
                                    <span class="text-secondary small fw-semibold text-uppercase d-block mb-1">Branch</span>
                                    <span id="vr-branch" class="text-dark">—</span>
                                </div>
                                <div class="col-6">
                                    <span class="text-secondary small fw-semibold text-uppercase d-block mb-1">Date of Exposure</span>
                                    <span id="vr-exposure" class="text-dark">—</span>
                                </div>
                            </div>
                        </div>

                        <!-- History Tab -->
                        <div class="tab-pane fade" id="tab-history">
                            <div id="historyToolbar" class="d-flex justify-content-end align-items-center mb-2" style="display:none;">
                                <span class="text-muted small me-2"><span id="selectedHistoryCount">0</span> selected</span>
                                <button type="button" id="deleteSelectedHistoryBtn" class="btn btn-sm btn-danger" disabled>
                                    <i class="fa-solid fa-trash-can me-1"></i>Delete Selected
                                </button>
                            </div>
                            <div id="historyLoading" class="text-center py-4 text-muted">
                                <div class="spinner-border spinner-border-sm me-2"></div>Loading history…
                            </div>
                            <div id="historyVaccinationsView"></div>
                        </div>
                    </div>

                </div>
                <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                    <div class="dropdown flex-grow-1">
                        <button class="btn btn-outline-primary dropdown-toggle w-100 rounded-3 py-2 fw-medium" type="button" data-bs-toggle="dropdown">
                            <i class="fa-solid fa-file-export me-1"></i>Generate Report
                        </button>
                        <ul class="dropdown-menu w-100">
                            <li><h6 class="dropdown-header">Current Record</h6></li>
                            <li><a class="dropdown-item vr-report-link" href="#" data-kind="pdf_record"><i class="fa-solid fa-file-pdf text-danger me-2"></i>PDF Report</a></li>
                            <li><a class="dropdown-item vr-report-link" href="#" data-kind="xlsx_record"><i class="fa-solid fa-file-excel text-success me-2"></i>Excel Report</a></li>
                            <li><hr class="dropdown-divider"></li>
                            <li><h6 class="dropdown-header">Full Patient History</h6></li>
                            <li><a class="dropdown-item vr-report-link" href="#" data-kind="pdf_patient"><i class="fa-solid fa-file-pdf text-danger me-2"></i>PDF Report</a></li>
                            <li><a class="dropdown-item vr-report-link" href="#" data-kind="xlsx_patient"><i class="fa-solid fa-file-excel text-success me-2"></i>Excel Report</a></li>
                        </ul>
                    </div>
                    <button type="button" class="btn btn-secondary rounded-3 py-2 fw-medium px-4" data-bs-dismiss="modal">Close</button>
                </div>
            </div>
        </div>
    </div>

    <!-- ════════════════════════════════════════════════════════════════════════
         VACCINATION DETAIL MODAL — full decrypted record for a history entry
     ═══════════════════════════════════════════════════════════════════════════ -->
    <div class="modal fade" id="vaccinationDetailModal" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered modal-lg">
            <div class="modal-content border-0 shadow rounded-4">
                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark">
                        <i class="fa-solid fa-file-waveform me-2 text-primary"></i>Vaccination Details
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body px-4 py-3" id="vaccinationDetailBody">
                    <div class="text-center py-4 text-muted">
                        <div class="spinner-border spinner-border-sm me-2"></div>Loading…
                    </div>
                </div>
                <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                    <div class="dropdown flex-grow-1">
                        <button class="btn btn-outline-primary dropdown-toggle w-100 rounded-3 py-2 fw-medium" type="button" data-bs-toggle="dropdown">
                            <i class="fa-solid fa-file-export me-1"></i>Generate Report
                        </button>
                        <ul class="dropdown-menu w-100">
                            <li><a class="dropdown-item vd-report-link" href="#" data-kind="pdf_record"><i class="fa-solid fa-file-pdf text-danger me-2"></i>PDF Report</a></li>
                            <li><a class="dropdown-item vd-report-link" href="#" data-kind="xlsx_record"><i class="fa-solid fa-file-excel text-success me-2"></i>Excel Report</a></li>
                        </ul>
                    </div>
                    <button type="button" class="btn btn-secondary rounded-3 py-2 fw-medium px-4" data-bs-dismiss="modal">Close</button>
                </div>
            </div>
        </div>
    </div>

    <!-- ════════════════════════════════════════════════════════════════════════
     SELECTED HISTORY RECORDS — DELETE CONFIRM MODAL
    ═══════════════════════════════════════════════════════════════════════════ -->
    <div class="modal fade" id="selectedDeleteModal" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content border-0 shadow rounded-4">
                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark">
                        <i class="fa-solid fa-triangle-exclamation me-2 text-danger"></i>Confirm Delete
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body px-4 py-4 text-center">
                    <div class="d-inline-flex align-items-center justify-content-center bg-danger bg-opacity-10 rounded-circle mb-3"
                        style="width:64px; height:64px;">
                        <i class="fa-solid fa-file-circle-minus fa-xl text-danger"></i>
                    </div>
                    <p class="text-dark mb-1">You are about to permanently delete</p>
                    <p class="fw-bold text-dark fs-5 mb-3">
                        <span id="selectedDeleteCount">0</span> selected record(s)
                    </p>
                    <div class="alert alert-warning border-0 rounded-3 py-2 px-3 small text-start mb-0">
                        <i class="fa-solid fa-circle-exclamation me-1"></i>
                        This action is <strong>irreversible</strong>. If <strong>no records remained</strong>, It will <strong>permanently delete this portal account</strong>.
                    </div>
                </div>
                <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                    <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                    <button type="button" class="btn btn-danger rounded-3 px-4 py-2 fw-medium" id="confirmSelectedDeleteBtn">
                        <i class="fa-solid fa-trash me-1"></i>Yes, Delete
                    </button>
                </div>
            </div>
        </div>
    </div>


    <!-- ════════════════════════════════════════════════════════════════════════
         DELETE RECORD MODAL
    ═══════════════════════════════════════════════════════════════════════════ -->
    <div class="modal fade" id="deleteRecordModal" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content border-0 shadow rounded-4">
                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark">
                        <i class="fa-solid fa-triangle-exclamation me-2 text-danger"></i>Confirm Delete
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <form method="post" action="record_handler.php" id="deleteRecordForm">
                    <input type="hidden" name="action"        value="delete_patient_all">
                    <input type="hidden" name="del_record_id" id="del_record_id" value="">
                    <div class="modal-body px-4 py-4 text-center">
                        <div class="d-inline-flex align-items-center justify-content-center bg-danger bg-opacity-10 rounded-circle mb-3"
                             style="width:64px; height:64px;">
                            <i class="fa-solid fa-file-circle-minus fa-xl text-danger"></i>
                        </div>
                        <p class="text-dark mb-1">You are about to permanently delete the record of:</p>
                        <p class="fw-bold text-dark fs-5 mb-1" id="del_record_name">—</p>
                        <p class="text-muted small mb-3" id="del_patient_no">—</p>
                        <div class="alert alert-warning border-0 rounded-3 py-2 px-3 small text-start mb-0">
                            <i class="fa-solid fa-circle-exclamation me-1"></i>
                            This action is <strong>irreversible</strong>. <strong>All visits and vaccination records for this patient</strong> will be permanently delete. <strong>including this patient portal account</strong>, not just this <strong>current</strong> one.
                        </div>
                    </div>
                    <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                        <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                        <button type="submit" class="btn btn-danger rounded-3 px-4 py-2 fw-medium" id="deleteRecordConfirmBtn">
                            <i class="fa-solid fa-trash me-1"></i>Yes, Delete
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <?php if ($can_delete): ?>
    <!-- ════════════════════════════════════════════════════════════════════════
        BULK DELETE PATIENTS MODAL
    ═══════════════════════════════════════════════════════════════════════════ -->
    <div class="modal fade" id="bulkDeletePatientsModal" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content border-0 shadow rounded-4">
                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark">
                        <i class="fa-solid fa-triangle-exclamation me-2 text-danger"></i>Confirm Bulk Delete
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <form method="post" action="record_handler.php" id="bulkDeletePatientsForm">
                    <input type="hidden" name="action" value="delete_patients_bulk">
                    <input type="hidden" name="record_ids" id="bulkDeletePatientsIds" value="">
                    <div class="modal-body px-4 py-4 text-center">
                        <div class="d-inline-flex align-items-center justify-content-center bg-danger bg-opacity-10 rounded-circle mb-3"
                            style="width:64px;height:64px;">
                            <i class="fa-solid fa-users-slash fa-xl text-danger"></i>
                        </div>
                        <p class="text-dark mb-1">You are about to permanently delete</p>
                        <p class="fw-bold text-dark fs-4 mb-1"><span id="bulkDeletePatientsCount">0</span> patient(s)</p>
                        <p class="text-muted small mb-3"><strong>All visits and vaccination records</strong> for these patients will be removed, <strong>including patient portal accounts</strong>.</p>
                        <div class="text-start border rounded-3 bg-light px-3 py-2 mb-3" style="max-height:140px;overflow-y:auto;">
                            <ul class="mb-0 ps-3 small text-dark" id="bulkDeletePatientsNameList"></ul>
                        </div>
                        <div class="alert alert-warning border-0 rounded-3 py-2 px-3 small text-start mb-0">
                            <i class="fa-solid fa-circle-exclamation me-1"></i>
                            This action is <strong>irreversible</strong>.
                        </div>
                    </div>
                    <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                        <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                        <button type="submit" class="btn btn-danger rounded-3 px-4 py-2 fw-medium" id="bulkDeletePatientsConfirmBtn">
                            <i class="fa-solid fa-trash me-1"></i>Yes, Delete All
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>
    <?php endif; ?>


    <!-- ════════════════════════════════════════════════════════════════════════
         JAVASCRIPT
    ═══════════════════════════════════════════════════════════════════════════ -->
    <script>
    window.addEventListener('pageshow', function (e) {
        if (e.persisted) window.location.replace(window.location.href);
    });

    document.addEventListener('DOMContentLoaded', function () {

const BRANCH_STOCKS      = <?= json_encode($current_stock_info) ?>;
    const ALL_BRANCH_STOCKS  = <?= json_encode($all_branch_stocks) ?>; // SuperAdmin only
    const IS_SUPER_ADMIN     = <?= json_encode($is_super_admin) ?>;

    // The active stock map always tracks whichever branch is currently
    // selected in the "Initial Branch" field of the record form — not just
    // the page-level filter. This matters for SuperAdmin, who can pick any
    // branch in the form regardless of what they're filtering the table by.
    let activeBranchStocks = BRANCH_STOCKS;

    const DOSE_KEYS = [
    { key: 'day0',  containerId: 'doseDay0'  },
    { key: 'day3',  containerId: 'doseDay3'  },
    { key: 'day7',  containerId: 'doseDay7'  },
    { key: 'day21', containerId: 'doseDay21' },
];

// ── Dose row locking ─────────────────────────────────────────────────────
// Once a dose has a saved date (i.e. it came back from get_record with
// dose.date populated — meaning it was already administered and its stock
// already deducted), lock its fields so a later edit to a DIFFERENT dose
// day can't accidentally change an already-recorded dose's site/brand/qty.
// update_record always restores-then-rededucts every dose row on save, so
// an unlocked-but-unchanged row nets to zero — but a row a user nudges by
// mistake would silently shift real stock. Locking removes that risk.
function lockDoseRow(form, key) {
    const meta = DOSE_KEYS.find(d => d.key === key);
    if (!meta) return;
    const container = document.getElementById(meta.containerId);
    if (!container || container.classList.contains('dose-locked')) return;

    container.classList.add('dose-locked');

    ['date', 'site', 'brand', 'qty'].forEach(part => {
        const el = form.querySelector(`[name="dose_${key}_${part}"]`);
        if (!el) return;

        // Disabled fields don't submit — mirror the value into a hidden
        // input under the same name so it still reaches the server.
        let hidden = form.querySelector(`input.dose-locked-mirror[name="dose_${key}_${part}"]`);
        if (!hidden) {
            hidden = document.createElement('input');
            hidden.type = 'hidden';
            hidden.name = `dose_${key}_${part}`;
            hidden.className = 'dose-locked-mirror';
            form.appendChild(hidden);
        }
        hidden.value = el.value;
        el.disabled = true;
    });

    const label = container.querySelector('.fw-bold');
    if (label && !label.querySelector('.dose-locked-badge')) {
        const badge = document.createElement('span');
        badge.className = 'badge bg-secondary-subtle text-secondary ms-2 dose-locked-badge';
        badge.innerHTML = '<i class="fa-solid fa-lock fa-xs"></i> Administered';
        label.appendChild(badge);
    }
}

// Reset all lock state — called every time the modal opens (new record or
// switching to edit a different record) so stale locks never carry over.
function unlockAllDoses(form) {
    DOSE_KEYS.forEach(({ key, containerId }) => {
        const container = document.getElementById(containerId);
        if (container) {
            container.classList.remove('dose-locked');
            const badge = container.querySelector('.dose-locked-badge');
            if (badge) badge.remove();
        }
        ['date', 'site', 'brand', 'qty'].forEach(part => {
            const el = form.querySelector(`[name="dose_${key}_${part}"]`);
            if (el) el.disabled = false;
        });
    });
    form.querySelectorAll('input.dose-locked-mirror').forEach(el => el.remove());
}

// ── Dose completeness validation ────────────────────────────────────────
// A dose row is optional (a record might only have Day 0 filled in so
// far), but if a user starts filling one in, all four fields must be
// present — a Date with no Brand, or a Brand with no Site/Qty, must not
// be allowed to save, since that's exactly the kind of partial row that
// causes stock bookkeeping to drift.
function validateDoseGroups(form) {
    let valid = true;
    const messages = [];

    DOSE_KEYS.forEach(({ key, containerId }) => {
        const container = document.getElementById(containerId);
        if (!container || container.style.display === 'none') return;
        if (container.classList.contains('dose-locked')) return; // already saved — immutable

        const dateEl  = form.querySelector(`[name="dose_${key}_date"]`);
        const siteEl  = form.querySelector(`[name="dose_${key}_site"]`);
        const brandEl = form.querySelector(`[name="dose_${key}_brand"]`);
        const qtyEl   = form.querySelector(`[name="dose_${key}_qty"]`);

        const date  = dateEl  ? dateEl.value  : '';
        const site  = siteEl  ? siteEl.value  : '';
        const brand = brandEl ? brandEl.value : '';
        const qty   = qtyEl   ? qtyEl.value   : '';

        // Site auto-fills once Initial Branch is chosen, and Qty defaults
        // to 1 — Date and Brand are the two fields that start genuinely
        // blank, so either one being touched signals intent to fill the row.
        const started = date !== '' || brand !== '';
        if (!started) {
            [dateEl, siteEl, brandEl, qtyEl].forEach(el => el && el.classList.remove('is-invalid'));
            return;
        }

        const missing = [];
        if (date === '') missing.push('Date');
        if (site === '') missing.push('Site');
        if (brand === '') missing.push('Brand');
        if (qty === '' || parseInt(qty, 10) <= 0) missing.push('Quantity');

        if (missing.length) {
            valid = false;
            const dayLabel = container.querySelector('.fw-bold')?.childNodes[0]?.textContent?.trim() || key;
            messages.push(`${dayLabel}: missing ${missing.join(', ')}`);
            [dateEl, siteEl, brandEl, qtyEl].forEach(el => el && el.classList.add('is-invalid'));
        } else {
            [dateEl, siteEl, brandEl, qtyEl].forEach(el => el && el.classList.remove('is-invalid'));
        }
    });

    return { valid, messages };
}

// Sums requested quantity per brand across every dose row that is
// actually "in play" — i.e. its container is visible AND the row
// has been filled in (a date chosen). An untouched default row
// (brand pre-selected, qty defaulted to 1, no date) is not a real request.
function collectDoseRequirements(form) {
    // { site: { brand: totalQty } } — a dose given at the Transferred
    // Branch draws from that branch's stock, not the Initial Branch's.
    const requirements = {};
    const vaccinationVisible = vaccinationSection.offsetParent !== null;
    if (!vaccinationVisible) return requirements;

    DOSE_KEYS.forEach(({ key, containerId }) => {
        const container = document.getElementById(containerId);
        if (!container || container.style.display === 'none') return;
        if (container.classList.contains('dose-locked')) return;

        const dateEl  = form.querySelector(`[name="dose_${key}_date"]`);
        const siteEl  = form.querySelector(`[name="dose_${key}_site"]`);
        const brandEl = form.querySelector(`[name="dose_${key}_brand"]`);
        const qtyEl   = form.querySelector(`[name="dose_${key}_qty"]`);

        const date  = dateEl ? dateEl.value : '';
        const site  = siteEl ? siteEl.value : '';
        const brand = brandEl ? brandEl.value : '';

        if (!date || !site || !brand) return;

        // Qty is blank by default now — while it's empty, assume 1 unit so the
        // stock check can flag an out-of-stock brand as soon as Date/Site/Brand
        // are chosen, instead of waiting for the user to manually type a qty.
        const qtyRaw = qtyEl ? qtyEl.value.trim() : '';
        const qty    = qtyRaw === '' ? 1 : parseInt(qtyRaw, 10);
        if (!Number.isFinite(qty) || qty <= 0) return;

        if (!requirements[site]) requirements[site] = {};
        requirements[site][brand] = (requirements[site][brand] || 0) + qty;
    });

    return requirements;
}

// Recomputes per-field warnings AND returns overall validity + messages.
// Call this on any relevant change, and again (authoritatively) on submit.
function refreshStockValidation() {
    const form = document.getElementById('patientRecordForm');

    document.querySelectorAll('.stock-warning').forEach(el => el.remove());
    document.querySelectorAll('select[name$="_brand"]').forEach(el => el.classList.remove('is-invalid'));

    const requirements = collectDoseRequirements(form);
    let allValid = true;
    const messages = [];

    Object.entries(requirements).forEach(([site, brands]) => {
        const siteStock = ALL_BRANCH_STOCKS[site];

        Object.entries(brands).forEach(([brand, needed]) => {
            const available = siteStock ? siteStock[brand] : undefined;
            if (available === undefined || available === null) return; // no stock rows yet — don't falsely flag

            if (needed > available) {
                allValid = false;
                const label = available <= 0 ? 'out of stock' : `requesting ${needed}, only ${available} in stock`;
                messages.push(`${brand} @ ${site}: ${label}`);

                DOSE_KEYS.forEach(({ key, containerId }) => {
                    const container = document.getElementById(containerId);
                    if (container && container.classList.contains('dose-locked')) return;

                    const brandSel = form.querySelector(`[name="dose_${key}_brand"]`);
                    const siteSel  = form.querySelector(`[name="dose_${key}_site"]`);
                    if (!brandSel || !siteSel) return;
                    if (brandSel.value !== brand || siteSel.value !== site) return;

                    if (brandSel.parentNode.querySelector('.stock-warning')) return;
                    const warn = document.createElement('div');
                    warn.className = 'text-danger small mt-1 stock-warning fw-bold';
                    warn.innerHTML = available <= 0
                        ? `<i class="fa-solid fa-triangle-exclamation"></i> Out of Stock at ${site}!`
                        : `<i class="fa-solid fa-triangle-exclamation"></i> Insufficient stock at ${site} — need ${needed}, have ${available}`;
                    brandSel.parentNode.appendChild(warn);
                    brandSel.classList.add('is-invalid');
                });
            }
        });
    });

    return { valid: allValid, messages };
}

    function updateActiveBranchStocks(branchName) {
        if (IS_SUPER_ADMIN) {
            activeBranchStocks = ALL_BRANCH_STOCKS[branchName] || {};
        } else {
            activeBranchStocks = BRANCH_STOCKS;
        }
        refreshStockValidation();
    }


    // Attach this to all vaccine brand selects in the modal
    document.addEventListener('change', function(e) {
        if (e.target && e.target.name && (e.target.name.includes('_brand') || e.target.name.includes('_qty') || e.target.name.includes('_site'))) {
            refreshStockValidation();
        }
        if (e.target && (e.target.name === 'initial_branch' || e.target.name === 'transferred_branch')) {
            updateDoseSiteOptions();
        }
    });

    // ── Generic nested-modal z-index fix ────────────────────────────────────
    // Whenever a modal opens while another modal is already open, Bootstrap
    // gives it the same base z-index as the first, and its backdrop can end
    // up rendering ABOVE the first modal — visually hiding it until the
    // second modal is closed. This bumps each new modal (and its backdrop)
    // above whatever is already open, so nested modals stack correctly.
    document.addEventListener('show.bs.modal', function (event) {
        const openModalsCount = document.querySelectorAll('.modal.show').length;
        if (openModalsCount === 0) return; // first modal — default z-index is fine

        const zIndex = 1055 + (openModalsCount * 20);
        event.target.style.zIndex = zIndex;

        // The backdrop for this modal is appended right after 'show.bs.modal' fires
        setTimeout(function () {
            const backdrops = document.querySelectorAll('.modal-backdrop');
            const topBackdrop = backdrops[backdrops.length - 1];
            if (topBackdrop) {
                topBackdrop.style.zIndex = zIndex - 5;
            }
        }, 0);
    });

    // Ordered, de-duplicated list of branches a dose is allowed to be logged
// at: the record's Initial Branch and, if set, its Transferred Branch.
// Every other branch is intentionally excluded — a dose can only be
// administered where the patient was actually seen.
function currentBranchOptions() {
    const form = document.getElementById('patientRecordForm');
    const initBranch  = form.querySelector('select[name="initial_branch"]')?.value || '';
    const transBranch = form.querySelector('select[name="transferred_branch"]')?.value || '';
    const list = [];
    if (initBranch) list.push(initBranch);
    if (transBranch && transBranch !== initBranch) list.push(transBranch);
    return list;
}

    function updateDoseSiteOptions() {
        const form = document.getElementById('patientRecordForm');
        const branches = currentBranchOptions();

        form.querySelectorAll('select.dose-site-select').forEach(sel => {
            if (sel.closest('.dose-locked')) return;
            const prevValue = sel.value;
            sel.innerHTML = '';

            const options = [...branches];
            // Preserve whatever was already selected even if it no longer
            // matches Initial/Transferred Branch (e.g. loading an older
            // record) instead of silently discarding a real saved value.
            if (prevValue && !options.includes(prevValue)) options.push(prevValue);

            if (options.length === 0) {
                const opt = document.createElement('option');
                opt.value = '';
                opt.textContent = '— Select Initial Branch first —';
                sel.appendChild(opt);
                sel.disabled = true;
                return;
            }

            sel.disabled = false;
            options.forEach(b => {
                const opt = document.createElement('option');
                opt.value = b;
                opt.textContent = b;
                sel.appendChild(opt);
            });
            sel.value = options.includes(prevValue) ? prevValue : options[0];
        });

        refreshStockValidation();
    }

        const CAN_DELETE = <?= json_encode($can_delete) ?>;

        const REPORT_URL = 'report_handler.php';

        document.querySelectorAll('.vr-report-link').forEach(link => {
            link.addEventListener('click', function (e) {
                e.preventDefault();
                const rid = document.getElementById('viewRecordModal').dataset.recordId;
                if (!rid) return;
                window.location.href = REPORT_URL + '?action=' + this.dataset.kind + '&record_id=' + encodeURIComponent(rid);
            });
        });
        document.querySelectorAll('.vd-report-link').forEach(link => {
            link.addEventListener('click', function (e) {
                e.preventDefault();
                const rid = document.getElementById('vaccinationDetailModal').dataset.recordId;
                if (!rid) return;
                window.location.href = REPORT_URL + '?action=' + this.dataset.kind + '&record_id=' + encodeURIComponent(rid);
            });
        });

        // ── Contact number handler ────────────────────────────────────────────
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
                    ? '+63 9' + digits.slice(0, 2) + ' ' + digits.slice(2, 5) + ' ' + digits.slice(5)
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
        }
        makeContactHandlers(
            document.getElementById('patient_contact_display'),
            document.getElementById('patient_contact')
        );

        let contactTouched = false;
        const contactDisplayEl = document.getElementById('patient_contact_display');
        const contactErrorEl   = document.getElementById('contactError');

        function validateContactLive() {
            const digits   = contactDisplayEl.value.replace(/\D/g, '');
            const complete = digits.length === 9;

            // Keep native validity (and therefore Bootstrap's :valid check icon)
            // in sync with the real 9-digit rule — this must run unconditionally,
            // not gated behind "touched", or the icon can go green too early.
            contactDisplayEl.setCustomValidity(complete ? '' : 'Incomplete contact number');

            if (!contactTouched) return;

            contactDisplayEl.classList.toggle('is-invalid', !complete);
            contactErrorEl.style.display = complete ? 'none' : '';
            contactErrorEl.textContent = complete
                ? ''
                : digits.length === 0
                    ? 'Contact number is required (9 digits).'
                    : `Contact number is required (9 digits) — ${digits.length}/9 entered.`;
        }

        contactDisplayEl.addEventListener('input', function () {
            contactTouched = true;
            validateContactLive();
        });
        contactDisplayEl.addEventListener('blur', function () {
            contactTouched = true;
            validateContactLive();
        });

        // ── DOB → Age ─────────────────────────────────────────────────────────
        const dobInput   = document.getElementById('dobInput');
        const ageDisplay = document.getElementById('ageDisplay');

        function calcAgeFromDob(v) {
            if (!v) { ageDisplay.value = ''; return; }
            const today = new Date(), birth = new Date(v);
            if (isNaN(birth.getTime()) || birth > today) { ageDisplay.value = ''; return; }
            let age = today.getFullYear() - birth.getFullYear();
            const m = today.getMonth() - birth.getMonth();
            if (m < 0 || (m === 0 && today.getDate() < birth.getDate())) age--;
            ageDisplay.value = age >= 0 ? age + (age <= 1 ? ' yr' : ' yrs') : '';
        }
        if (dobInput) {
            dobInput.addEventListener('change', function () { calcAgeFromDob(this.value); });
            dobInput.addEventListener('input',  function () { calcAgeFromDob(this.value); });
        }

        // ── Category → Show/Hide sections ────────────────────────────────────
        const catI       = document.getElementById('catI');
        const catII      = document.getElementById('catII');
        const catIII     = document.getElementById('catIII');
        const catBooster = document.getElementById('catBooster');

        const vaccinationSection    = document.getElementById('vaccinationSection');
        const rigSection            = document.getElementById('rigSection');
        const boosterHistorySection = document.getElementById('boosterHistorySection');
        const doseDay7              = document.getElementById('doseDay7');
        const doseDay21             = document.getElementById('doseDay21');

        function syncConditionalRequired(scopeEl) {
            scopeEl.querySelectorAll('[data-conditional-required]').forEach(el => {
                const visible = el.offsetParent !== null; // false if el or any ancestor is display:none
                el.disabled = !visible;                    // excluded from validation AND from submission
                if (visible) {
                    el.setAttribute('required', 'required');
                } else {
                    el.removeAttribute('required');
                    el.setCustomValidity('');
                }
            });
        }

        function syncProphylaxisForCategory() {
            const proPEPEl     = document.getElementById('proPEP');
            const proPREPEl    = document.getElementById('proPREP');
            const proBoosterEl = document.getElementById('proBooster');
            const allPro = [proPEPEl, proPREPEl, proBoosterEl];

            // Reset — start every option enabled/visible again
            allPro.forEach(el => {
                el.disabled = false;
                el.closest('.form-check')?.classList.remove('opacity-50');
            });

            let forced = null;
            if (catI.checked) {
                forced = proPREPEl;       // Category I  -> PREP only
            } else if (catII.checked || catIII.checked) {
                forced = proPEPEl;        // Category II/III -> PEP only
            } else if (catBooster.checked) {
                forced = proBoosterEl;    // Booster -> Booster only
            }

            if (forced) {
                allPro.forEach(el => {
                    if (el !== forced) {
                        el.checked  = false;
                        el.disabled = true;
                        el.closest('.form-check')?.classList.add('opacity-50');
                    }
                });
                forced.checked  = true;
                forced.disabled = false;
            }
        }

        function updateCategoryUI() {
            vaccinationSection.style.display    = '';
            rigSection.style.display            = 'none';
            boosterHistorySection.style.display = 'none';
            doseDay7.style.display  = '';
            doseDay21.style.display = '';

            if (catI.checked) {
                vaccinationSection.style.display = 'none';
            } else if (catII.checked) {
                // show all, no RIG
            } else if (catIII.checked) {
                rigSection.style.display = '';
            } else if (catBooster.checked) {
                boosterHistorySection.style.display = '';
                doseDay7.style.display  = 'none';
                doseDay21.style.display = 'none';
            }

            // Lock Prophylaxis Designation to whichever option matches the chosen
            // Exposure Category, instead of only flagging a mismatch at submit time.
            syncProphylaxisForCategory();

            // Single source of truth — replaces setRigRequired()
            syncConditionalRequired(document.getElementById('patientRecordForm'));
        }

        [catI, catII, catIII, catBooster].forEach(el => el.addEventListener('change', updateCategoryUI));
        updateCategoryUI();

        // ══════════════════════════════════════════════════════════════════════
        // PATIENT LOOKUP (AJAX)
        // ══════════════════════════════════════════════════════════════════════
        const lookupBtn    = document.getElementById('lookupPatientBtn');
        const lookupIcon   = document.getElementById('lookupIcon');
        const nameInput    = document.getElementById('patientNameInput');
        const hiddenPatNo  = document.getElementById('hiddenPatientNo');
        const banner       = document.getElementById('existingPatientBanner');
        const bannerPatNo  = document.getElementById('bannerPatientNo');
        const vaccinationsList = document.getElementById('historyVaccinationsList');
        const clearLookup  = document.getElementById('clearPatientLookup');

        const patientNoDisplay = document.getElementById('patientNoDisplay');
        const patientNoBadge   = document.getElementById('patientNoBadge');
        const matchPanel       = document.getElementById('patientMatchPanel');
        const matchList        = document.getElementById('patientMatchList');
        let isExistingPatient  = false;
        let confirmedNewName   = '';   // name the user confirmed as "a different person"

        // ── Full-name validation ─────────────────────────────────────────────
        const NAME_RE = /^\p{L}[\p{L}\p{M}.'’-]*(?: \p{L}[\p{L}\p{M}.'’,-]*)+$/u;
        function normalizeName(v) { return v.replace(/\s+/g, ' ').trim(); }
        function nameProblem(v) {
            v = normalizeName(v);
            if (!v) return 'Full name is required.';
            if (v.length < 3 || v.length > 100) return 'Full name must be 3–100 characters.';
            if (/\d/.test(v)) return 'Full name cannot contain numbers.';
            if (!NAME_RE.test(v)) return "Enter first and last name using letters only (spaces, . ' - allowed).";
            return '';
        }
        function validateNameField(showState) {
            const msg = nameProblem(nameInput.value);
            nameInput.setCustomValidity(msg);
            document.getElementById('nameError').textContent = msg || 'Full name is required.';
            if (showState) nameInput.classList.toggle('is-invalid', msg !== '' && nameInput.value !== '');
            return msg === '';
        }
        nameInput.addEventListener('input', function () { confirmedNewName = ''; validateNameField(true); });
        nameInput.addEventListener('blur',  function () {
            if (!nameInput.readOnly) nameInput.value = normalizeName(nameInput.value);
            validateNameField(true);
        });

        // ── Patient number handling ──────────────────────────────────────────
        function setPatientNo(no, existing) {
            hiddenPatNo.value        = no || '';
            patientNoDisplay.value   = no || '';
            isExistingPatient        = !!existing;
            patientNoBadge.textContent = existing ? 'Existing' : 'New';
            patientNoBadge.className   = 'input-group-text small ' + (existing ? 'bg-primary-subtle text-primary' : 'bg-success-subtle text-success');
        }
        async function assignNewPatientNo() {
            setPatientNo('', false);
            patientNoDisplay.placeholder = 'Generating…';
            try {
                const r = await fetch('record_handler.php?action=generate_patient_no',
                    { headers: { 'X-Requested-With': 'XMLHttpRequest' } });
                const d = await r.json();
                setPatientNo(d.patient_no, false);
            } catch (err) {
                patientNoDisplay.placeholder = 'Will be assigned on save';
            }
        }

        function showBanner(data) {
            setPatientNo(data.patient_no, true);
            bannerPatNo.textContent = data.patient_no;
            matchPanel.style.display = 'none';

            nameInput.value = data.patient_name;
            validateNameField(false);
            if (dobInput) { dobInput.value = data.dob; calcAgeFromDob(data.dob); }

            const genderSel = document.querySelector('select[name="gender"]');
            if (genderSel && data.gender) genderSel.value = data.gender;

            if (data.contact) {
                const contactDisplay = document.getElementById('patient_contact_display');
                const hidden         = document.getElementById('patient_contact');
                const digits = data.contact.replace(/\D/g, '');
                const last9  = digits.length >= 9 ? digits.slice(-9) : '';
                if (contactDisplay) contactDisplay.value = formatContactDisplay(last9);
                if (hidden)         hidden.value         = data.contact;
                validateContactLive();
            }
            if (data.address) document.getElementById('addressInput').value = data.address;
            if (data.email)   document.getElementById('emailInput').value   = data.email;

            vaccinationsList.innerHTML = '';
            if (data.history && data.history.length) {
                data.history.forEach(function (ep) {
                    const pill = document.createElement('span');
                    pill.className = 'badge rounded-pill history-pill px-2 py-1 ' + (catMap[ep.exp_category] || 'bg-secondary-subtle text-secondary');
                    pill.textContent = `Cat. ${ep.exp_category} — ${ep.record_status} — ${ep.date_exposure || '?'}`;
                    vaccinationsList.appendChild(pill);
                });
            } else {
                vaccinationsList.innerHTML = '<span class="text-muted small">No previous vaccinations found.</span>';
            }

            banner.style.display = '';
            nameInput.readOnly   = true;
        }

        function hideBanner() {
            banner.style.display     = 'none';
            matchPanel.style.display = 'none';
            hiddenPatNo.value        = '';
            isExistingPatient        = false;
            nameInput.readOnly       = false;
        }

        // ── Same-name matches ────────────────────────────────────────────────
        async function fetchMatches(name) {
            const resp = await fetch('record_handler.php?action=lookup_patient&name=' + encodeURIComponent(name),
                { headers: { 'X-Requested-With': 'XMLHttpRequest' } });
            const data = await resp.json();
            return data.found ? (data.matches || []) : [];
        }

        function renderMatches(matches) {
            matchList.innerHTML = '';
            matches.forEach(function (m) {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'btn btn-light border text-start p-2';
                const l1 = document.createElement('div');
                l1.className = 'fw-semibold';
                l1.textContent = m.patient_name + ' · ' + m.patient_no;
                const l2 = document.createElement('div');
                l2.className = 'small text-muted';
                l2.textContent = 'DOB: ' + (m.dob || '—') + ' · ' + (m.gender || '—') + ' · '
                    + (m.address || 'no address') + ' · ' + (m.history ? m.history.length : 0) + ' visit(s)';
                btn.append(l1, l2);
                btn.addEventListener('click', () => showBanner(m));
                matchList.appendChild(btn);
            });
            matchPanel.style.display = '';
        }

        document.getElementById('matchNewPatientBtn').addEventListener('click', function () {
            confirmedNewName = normalizeName(nameInput.value);
            matchPanel.style.display = 'none';
        });

        if (lookupBtn) {
            lookupBtn.addEventListener('click', async function () {
                nameInput.value = normalizeName(nameInput.value);
                if (!validateNameField(true)) { nameInput.classList.add('is-invalid'); nameInput.focus(); return; }

                lookupIcon.className = 'fa-solid fa-spinner fa-spin';
                lookupBtn.disabled   = true;
                try {
                    const matches = await fetchMatches(nameInput.value);
                    if (matches.length) {
                        renderMatches(matches);
                    } else {
                        nameInput.classList.add('is-valid');
                        setTimeout(() => nameInput.classList.remove('is-valid'), 1500);
                    }
                } catch (err) {
                    console.error('Lookup error', err);
                } finally {
                    lookupIcon.className = 'fa-solid fa-magnifying-glass';
                    lookupBtn.disabled   = false;
                }
            });
        }

        const catMap = {
            'I':       'badge-cat-i',
            'II':      'badge-cat-ii',
            'III':     'badge-cat-iii',
            'Booster': 'badge-cat-booster',
        };
        const statusMap = {
            'Ongoing':    'badge-ongoing',
            'Completed':  'badge-completed',
            'Incomplete': 'badge-incomplete',
        };



                // ══════════════════════════════════════════════════════════════════════
        // HISTORY TAB — bulk delete (Admin only)
        // ══════════════════════════════════════════════════════════════════════
        function updateHistorySelectionUI() {
            const checked = document.querySelectorAll('.history-del-checkbox:checked');
            const countEl = document.getElementById('selectedHistoryCount');
            const btn     = document.getElementById('deleteSelectedHistoryBtn');
            if (!countEl || !btn) return;
            countEl.textContent = checked.length;
            btn.disabled = checked.length === 0;
        }

        const deleteSelectedBtn        = document.getElementById('deleteSelectedHistoryBtn');
        const selectedDeleteModal      = document.getElementById('selectedDeleteModal');
        const selectedDeleteCount      = document.getElementById('selectedDeleteCount');
        const confirmSelectedDeleteBtn = document.getElementById('confirmSelectedDeleteBtn');

        // Open the confirm modal (no longer uses window.confirm)
        if (deleteSelectedBtn && selectedDeleteModal) {
            deleteSelectedBtn.addEventListener('click', function () {
                const checked = document.querySelectorAll('.history-del-checkbox:checked');
                if (!checked.length) return;

                selectedDeleteCount.textContent = checked.length;
                bootstrap.Modal.getOrCreateInstance(selectedDeleteModal).show();
            });
        }

        // Actually perform the bulk delete once confirmed in the modal
        if (confirmSelectedDeleteBtn) {
            confirmSelectedDeleteBtn.addEventListener('click', async function () {
                const checked = Array.from(document.querySelectorAll('.history-del-checkbox:checked'))
                    .map(cb => cb.value);

                const modalInstance = bootstrap.Modal.getOrCreateInstance(selectedDeleteModal);

                if (!checked.length) {
                    modalInstance.hide();
                    return;
                }

                confirmSelectedDeleteBtn.disabled  = true;
                confirmSelectedDeleteBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Deleting…';

                try {
                    const resp = await fetch('record_handler.php?action=delete_records_bulk', {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/x-www-form-urlencoded',
                            'X-Requested-With': 'XMLHttpRequest'
                        },
                        body: 'record_ids=' + encodeURIComponent(checked.join(','))
                    });
                    const data = await resp.json();

                    if (data.error) {
                        alert('Delete failed: ' + data.error);
                        confirmSelectedDeleteBtn.disabled  = false;
                        confirmSelectedDeleteBtn.innerHTML = '<i class="fa-solid fa-trash me-1"></i>Yes, Delete';
                        return;
                    }

                    // Reload so the table + modal reflect the deletion
                    window.location.reload();
                } catch (err) {
                    console.error('Bulk delete error', err);
                    alert('Delete failed. Please try again.');
                    confirmSelectedDeleteBtn.disabled  = false;
                    confirmSelectedDeleteBtn.innerHTML = '<i class="fa-solid fa-trash me-1"></i>Yes, Delete';
                }
            });
        }

        // if (lookupBtn) {
        //     lookupBtn.addEventListener('click', async function () {
        //         const name = nameInput.value.trim();
        //         if (!name) { nameInput.focus(); return; }

        //         lookupIcon.className = 'fa-solid fa-spinner fa-spin';
        //         lookupBtn.disabled   = true;

        //         try {
        //             const resp = await fetch(
        //                 'record_handler.php?action=lookup_patient&name=' + encodeURIComponent(name),
        //                 { headers: { 'X-Requested-With': 'XMLHttpRequest' } }
        //             );
        //             const data = await resp.json();

        //             if (data.found) {
        //                 showBanner(data);
        //             } else {
        //                 hideBanner();
        //                 // Small visual feedback: no match
        //                 nameInput.classList.add('is-valid');
        //                 setTimeout(() => nameInput.classList.remove('is-valid'), 1500);
        //             }
        //         } catch (err) {
        //             console.error('Lookup error', err);
        //         } finally {
        //             lookupIcon.className = 'fa-solid fa-magnifying-glass';
        //             lookupBtn.disabled   = false;
        //         }
        //     });
        // }

            if (clearLookup) {
            clearLookup.addEventListener('click', function () {
                hideBanner();
                nameInput.value = '';
                confirmedNewName = '';
                assignNewPatientNo();
                nameInput.focus();
            });
        }

        // ── Update Patient Account Modal ─────────────────────────────────────
        const updateAccountModal = document.getElementById('updateAccountModal');
        if (updateAccountModal) {
            updateAccountModal.addEventListener('show.bs.modal', function (event) {
                const btn = event.relatedTarget;
                document.getElementById('acct_patient_no').value = btn.getAttribute('data-patient-no') || '';
                document.getElementById('acct_patient_no_display').textContent = btn.getAttribute('data-patient-no') || '—';
                document.getElementById('acct_patient_name').textContent = btn.getAttribute('data-name') || '—';
                document.getElementById('acct_username').value = btn.getAttribute('data-username') || '';
                document.getElementById('acct_password').value = '';
                document.getElementById('acct_password_confirm').value = '';
                document.getElementById('acctPasswordError').style.display = 'none';
            });

            const updateAccountForm = document.getElementById('updateAccountForm');
            updateAccountForm.addEventListener('submit', function (e) {
                const pass    = document.getElementById('acct_password').value;
                const confirm = document.getElementById('acct_password_confirm').value;
                const err     = document.getElementById('acctPasswordError');
                if (pass !== confirm) {
                    e.preventDefault();
                    err.style.display = '';
                    return;
                }
                const btn = document.getElementById('updateAccountBtn');
                btn.disabled  = true;
                btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Saving…';
            });
        }

        // ── New Record Modal — open ───────────────────────────────────────────
        const newRecordModal = document.getElementById('newRecordModal');
                if (newRecordModal) {
            newRecordModal.addEventListener('show.bs.modal', async function (event) {
                const trigger = event.relatedTarget;
                const mode    = trigger ? (trigger.getAttribute('data-mode') ?? 'new') : 'new';
                const title   = document.getElementById('modalRecordTitle');
                const form    = document.getElementById('patientRecordForm');
                const saveBtn = document.getElementById('saveRecordBtn');
                const recForm = document.getElementById('patientRecordForm');

                // if (saveBtn && recForm) {
                //     recForm.addEventListener('submit', function (e) {
                //     let valid = true;

                //     // Standard HTML5-required fields (Biting Incident, name, dob, branch, etc.)
                //     if (!recForm.checkValidity()) {
                //         valid = false;
                //     }
                //     recForm.classList.add('was-validated');

                //     // Exposure Category (radio group)
                //     const catChecked = recForm.querySelector('input[name="expCategory"]:checked');
                //     const catError    = document.getElementById('catCategoryError');
                //     catError.style.display = catChecked ? 'none' : '';
                //     if (!catChecked) valid = false;

                //     // Prophylaxis Designation (radio group)
                //     const proChecked = recForm.querySelector('input[name="proDesignation"]:checked');
                //     const proError    = document.getElementById('proDesignationError');
                //     proError.style.display = proChecked ? 'none' : '';
                //     if (!proChecked) valid = false;

                //     if (!valid) {
                //         e.preventDefault();
                //         e.stopPropagation();

                //         // Scroll to the first problem
                //         const firstInvalid = recForm.querySelector(':invalid');
                //         if (firstInvalid) {
                //             firstInvalid.scrollIntoView({ behavior: 'smooth', block: 'center' });
                //             firstInvalid.focus();
                //         } else if (!catChecked) {
                //             document.getElementById('catGroup').scrollIntoView({ behavior: 'smooth', block: 'center' });
                //         } else if (!proChecked) {
                //             document.getElementById('proGroup').scrollIntoView({ behavior: 'smooth', block: 'center' });
                //         }
                //         return;
                //     }

                //     saveBtn.disabled  = true;
                //     saveBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Saving…';
                //     });
                // }

                // Reset form first
                form.reset();
                unlockAllDoses(form);
                if (ageDisplay) ageDisplay.value = '';
                const cd = document.getElementById('patient_contact_display');
                if (cd) cd.value = '';
                hideBanner();
                nameInput.readOnly = false;
                updateCategoryUI();

                // Lookup/search is only relevant when creating a new record
                const lookupHintEl = document.getElementById('lookupHint');
                if (mode === 'edit') {
                    lookupBtn.style.display = 'none';
                    if (lookupHintEl) lookupHintEl.style.display = 'none';
                } else {
                    lookupBtn.style.display = '';
                    if (lookupHintEl) lookupHintEl.style.display = '';
                }
                recForm.classList.remove('was-validated');
                    document.getElementById('catCategoryError').style.display = 'none';
                    document.getElementById('proDesignationError').style.display = 'none';
                    document.getElementById('rigTypeError').style.display = 'none';
                    document.getElementById('ageError').style.display = 'none';
                    document.getElementById('contactError').style.display = 'none';
                    document.getElementById('patient_contact_display').classList.remove('is-invalid');
                    document.getElementById('stockValidationAlert').style.display = 'none';

                    contactTouched = false;
                    document.getElementById('contactError').textContent = 'Contact number is required (9 digits).';

                if (mode === 'edit') {
                    const recordId = trigger.getAttribute('data-record-id');
                    const pNo      = trigger.getAttribute('data-patient-no');
                    const name     = trigger.getAttribute('data-name');

                    title.textContent = 'Edit Record — (' + pNo + ')';

                    // Switch form to update mode
                    form.querySelector('input[name="action"]').value = 'update_record';

                    // Show loading state on save button
                    saveBtn.disabled  = true;
                    saveBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Loading…';

                    try {
                        const resp = await fetch(
                            'record_handler.php?action=get_record&record_id=' + encodeURIComponent(recordId),
                            { headers: { 'X-Requested-With': 'XMLHttpRequest' } }
                        );
                        const d = await resp.json();

                        if (d.error) {
                            alert('Could not load record: ' + d.error);
                            return;
                        }

                        // ── Hidden fields ─────────────────────────────────────
                        // document.getElementById('hiddenPatientNo').value       = d.patient_no;
                        setPatientNo(d.patient_no, true);
                        form.querySelector('input[name="record_id"]').value    = d.id;

                        // ── Patient Info ──────────────────────────────────────
                        nameInput.value = d.patient_name;
                        // nameInput.readOnly = true; // lock name on edit

                        if (dobInput) {
                            dobInput.value = d.dob;
                            calcAgeFromDob(d.dob);
                        }

                        const genderSel = form.querySelector('select[name="gender"]');
                        if (genderSel && d.gender) genderSel.value = d.gender;

                        // Contact
                        if (d.contact) {
                            const cDisplay = document.getElementById('patient_contact_display');
                            const cHidden  = document.getElementById('patient_contact');
                            const digits   = d.contact.replace(/\D/g, '');
                            const last9    = digits.length >= 9 ? digits.slice(-9) : '';
                            if (cDisplay) cDisplay.value = formatContactDisplay(last9);
                            if (cHidden)  cHidden.value  = d.contact;
                            validateContactLive();
                        }

                        const branchSel = form.querySelector('select[name="initial_branch"]');
                        if (branchSel && d.initial_branch) branchSel.value = d.initial_branch;

                        const transSel = form.querySelector('select[name="transferred_branch"]');
                        if (transSel) transSel.value = d.transferred_branch || '';

                        // ── Address ───────────────────────────────────
                        setVal(form, 'address', d.address);
                        setVal(form, 'email', d.email);

                        // ── Biting Incident ───────────────────────────────────
                        setVal(form, 'date_exposure',  d.date_exposure);
                        setVal(form, 'place_exposure', d.place_exposure);
                        setVal(form, 'type_exposure',  d.type_exposure);
                        setVal(form, 'source_exposure',d.source_exposure);
                        setVal(form, 'bite_location',  d.bite_location);

                        // Category radio
                        const catRadio = form.querySelector('input[name="expCategory"][value="' + d.exp_category + '"]');
                        if (catRadio) { catRadio.checked = true; catRadio.dispatchEvent(new Event('change')); }

                        // Prophylaxis radio
                        const proRadio = form.querySelector('input[name="proDesignation"][value="' + d.pro_designation + '"]');
                        if (proRadio) proRadio.checked = true;

                        // ── Booster history ───────────────────────────────────
                        setVal(form, 'last_arv_date',  d.last_arv_date);
                        setVal(form, 'prev_arv_brand', d.prev_arv_brand);

                        // ── Co-administered biologics ─────────────────────────
                        setVal(form, 'tig_date', d.tig_date);
                        setVal(form, 'tig_site', d.tig_site);
                        const tigSel = form.querySelector('select[name="tig_type"]');
                        if (tigSel && d.tig_type) tigSel.value = d.tig_type;

                        // RIG
                        if (d.rig_type) {
                            const rigRadio = form.querySelector('input[name="rigType"][value="' + d.rig_type + '"]');
                            if (rigRadio) rigRadio.checked = true;
                        }
                        setCheck(form, 'wound_infilt', d.wound_infilt);
                        setCheck(form, 'weight_based', d.weight_based);
                        setVal(form, 'erig_dosage',         d.erig_dosage);
                        setVal(form, 'rig_administered_by', d.rig_administered_by);

                        if (d.rig_type || d.erig_dosage || d.rig_administered_by) {
                            document.getElementById('rigSection').style.display = '';
                        }

                        // ── Vaccination doses ─────────────────────────────────
                        const doseMap = d.doses || {};
                        populateDose(form, 'day0',  doseMap['Day 0']);
                        populateDose(form, 'day3',  doseMap['Day 3']);
                        populateDose(form, 'day7',  doseMap['Day 7']);
                        populateDose(form, 'day21', doseMap['Day 21/28']);

                        // ── Record meta ───────────────────────────────────────
                        const statusSel = form.querySelector('select[name="record_status"]');
                        if (statusSel) statusSel.value = d.record_status;

                        const animalSel = form.querySelector('select[name="animal_status"]');
                        if (animalSel && d.animal_status) animalSel.value = d.animal_status;

                        setVal(form, 'remarks', d.remarks);

                    } catch (err) {
                        console.error('get_record error', err);
                        alert('Failed to load record data. Please try again.');
                    } finally {
                        saveBtn.disabled  = false;
                        saveBtn.innerHTML = '<i class="fa-solid fa-floppy-disk me-2"></i>Save Record';
                    }

                } else {
                    // New record mode
                    title.textContent = 'New Patient Record';
                    form.querySelector('input[name="action"]').value    = 'save_record';
                    form.querySelector('input[name="record_id"]').value = '';
                    saveBtn.disabled  = false;
                    saveBtn.innerHTML = '<i class="fa-solid fa-floppy-disk me-2"></i>Save Record';
                    assignNewPatientNo();
                }

                // Keep the out-of-stock check pinned to whatever branch is
                // now actually selected in the form (edit prefill or the
                // default "new record" selection).
                updateDoseSiteOptions();
            });
        }

        // ── Helpers for form population ───────────────────────────────────────
        function setVal(form, name, val) {
            const el = form.querySelector('[name="' + name + '"]');
            if (el) el.value = val || '';
        }
        function setCheck(form, name, checked) {
            const el = form.querySelector('[name="' + name + '"]');
            if (el) el.checked = !!checked;
        }
        function populateDose(form, key, dose) {
            if (!dose) return;
            const dateEl  = form.querySelector('[name="dose_' + key + '_date"]');
            const siteEl  = form.querySelector('[name="dose_' + key + '_site"]');
            const brandEl = form.querySelector('[name="dose_' + key + '_brand"]');
            const qtyEl   = form.querySelector('[name="dose_' + key + '_qty"]');
            if (dateEl) dateEl.value = dose.date || '';
            if (siteEl && dose.site) {
                if (![...siteEl.options].some(o => o.value === dose.site)) {
                    const opt = document.createElement('option');
                    opt.value = dose.site;
                    opt.textContent = dose.site;
                    siteEl.appendChild(opt);
                }
                siteEl.disabled = false;
                siteEl.value = dose.site;
            }
            if (brandEl && dose.brand) brandEl.value = dose.brand;
            if (qtyEl) qtyEl.value = (dose.qty !== undefined && dose.qty !== null && dose.qty !== '') ? dose.qty : '';

            // A dose that already has a saved date has already been administered
            // and already deducted from stock — lock it so a later edit can't
            // accidentally shift real inventory.
            if (dose.date) {
                lockDoseRow(form, key);
            }
        }

        // ── View Record Modal ─────────────────────────────────────────────────
        const viewRecordModal = document.getElementById('viewRecordModal');
        if (viewRecordModal) {
            viewRecordModal.addEventListener('show.bs.modal', async function (event) {
                const btn = event.relatedTarget;
                viewRecordModal.dataset.recordId = btn.getAttribute('data-record-id');

                const photoUrl = btn.getAttribute('data-photo') || '';
                const wrapper  = document.getElementById('vr-photo-wrapper');
                if (photoUrl) {
                    wrapper.innerHTML = `<img src="${photoUrl}" alt="" class="profile-img">`;
                } else {
                    wrapper.innerHTML = `<div class="profile-img-fallback-bg">
                        <i class="fa-solid fa-user-tie fs-4 text-secondary profile-img-icon-fallback"></i>
                    </div>`;
                }
                document.getElementById('vr-name').textContent       = btn.getAttribute('data-name');
                document.getElementById('vr-patient-no').textContent = btn.getAttribute('data-patient-no');

                const status = btn.getAttribute('data-status');
                const badge  = document.getElementById('vr-status');
                badge.textContent = status;
                badge.className   = 'badge rounded-pill px-2 py-1 ' + (statusMap[status] ?? 'bg-secondary-subtle text-secondary');

                // ── Category, Branch, Exposure (previously never populated) ────────────
                const category = btn.getAttribute('data-category') || '';
                const catBadge  = document.getElementById('vr-category');
                catBadge.textContent = category ? ('Cat. ' + category) : '—';
                catBadge.className   = 'badge rounded-pill px-2 py-1 ' + (catMap[category] ?? 'bg-secondary-subtle text-secondary');

                const branch      = btn.getAttribute('data-branch') || '';
                const transBranch = btn.getAttribute('data-transferred-branch') || '';
                document.getElementById('vr-branch').textContent = branch
                    + (transBranch ? ' → ' + transBranch : '');

                const exposure = btn.getAttribute('data-exposure') || '';
                document.getElementById('vr-exposure').textContent = exposure !== '' ? exposure : '—';

                // Load full history via lookup
                const name     = btn.getAttribute('data-name');
                const histView = document.getElementById('historyVaccinationsView');
                const histLoad = document.getElementById('historyLoading');
                const histBadge= document.getElementById('historyCountBadge');

                histView.innerHTML = '';
                histLoad.style.display = '';

                try {
                    const resp = await fetch(
                        'record_handler.php?action=lookup_patient&patient_no=' + encodeURIComponent(btn.getAttribute('data-patient-no')),
                        { headers: { 'X-Requested-With': 'XMLHttpRequest' } }
                    );
                    const data = await resp.json();
                    histLoad.style.display = 'none';

                    if (data.found && data.history && data.history.length) {
                        histBadge.textContent = data.history.length;

                        const toolbar = document.getElementById('historyToolbar');
                        toolbar.style.display = CAN_DELETE ? '' : 'none';
                        updateHistorySelectionUI();

                        data.history.forEach(function (ep, idx) {
                            const card = document.createElement('div');
                            card.className = 'vaccination-card';
                            const catCls    = catMap[ep.exp_category]   || 'bg-secondary-subtle text-secondary';
                            const statCls   = statusMap[ep.record_status] || 'bg-secondary-subtle text-secondary';
                            const checkboxHtml = CAN_DELETE
                                ? `<input type="checkbox" class="form-check-input history-del-checkbox me-2 mt-1" value="${ep.id}">`
                                : '';
                            card.innerHTML = `
                                <div class="d-flex justify-content-between align-items-start mb-1">
                                    <span class="fw-semibold text-dark small d-flex align-items-start">${checkboxHtml}Vaccination ${data.history.length - idx}</span>
                                    <div class="d-flex gap-1">
                                        <span class="badge rounded-pill px-2 py-1 ${catCls}">Cat. ${ep.exp_category}</span>
                                        <span class="badge rounded-pill px-2 py-1 ${statCls}">${ep.record_status}</span>
                                    </div>
                                </div>
                                <div class="text-muted small">
                                    <i class="fa-solid fa-calendar-day me-1"></i>Exposure: ${ep.date_exposure || '—'}
                                    &nbsp;·&nbsp;
                                    <i class="fa-solid fa-syringe me-1"></i>Last Dose: ${ep.last_dose}
                                    &nbsp;·&nbsp;
                                    <i class="fa-solid fa-location-dot me-1"></i>${ep.initial_branch}
                                </div>
                                ${ep.type_exposure ? `<div class="text-muted small mt-1"><i class="fa-solid fa-paw me-1"></i>${ep.type_exposure}${ep.source_exposure ? ' — ' + ep.source_exposure : ''}</div>` : ''}
                                <div class="text-primary small mt-1"><i class="fa-solid fa-arrow-up-right-from-square me-1"></i>Click to view full record</div>
                            `;
                            card.style.cursor = 'pointer';
                            card.addEventListener('click', (e) => {
                                if (e.target.classList.contains('history-del-checkbox')) return;
                                showVaccinationDetail(ep.id);
                            });
                            const cb = card.querySelector('.history-del-checkbox');
                            if (cb) {
                                cb.addEventListener('click', (e) => e.stopPropagation());
                                cb.addEventListener('change', updateHistorySelectionUI);
                            }
                            histView.appendChild(card);
                        });
                    } else {
                        histBadge.textContent = '0';
                        histView.innerHTML    = '<p class="text-muted small text-center py-3">No history found for this patient.</p>';
                        document.getElementById('historyToolbar').style.display = 'none';
                    }
                } catch (err) {
                    histLoad.style.display = 'none';
                    histView.innerHTML     = '<p class="text-danger small">Failed to load history.</p>';
                }
                // ══════════════════════════════════════════════════════════════════════
        // VACCINATION DETAIL (fetches full decrypted record for a history entry)
        // ══════════════════════════════════════════════════════════════════════
        async function showVaccinationDetail(recordId) {
            const modalEl = document.getElementById('vaccinationDetailModal');
            modalEl.dataset.recordId = recordId;
            const bodyEl  = document.getElementById('vaccinationDetailBody');
            const modal   = bootstrap.Modal.getOrCreateInstance(modalEl);
            const url     = (typeof HANDLER_URL !== 'undefined' ? HANDLER_URL : 'record_handler.php');

            bodyEl.innerHTML = `
                <div class="text-center py-4 text-muted">
                    <div class="spinner-border spinner-border-sm me-2"></div>Loading…
                </div>`;
            modal.show();

            try {
                const resp = await fetch(
                    url + '?action=get_record&record_id=' + encodeURIComponent(recordId),
                    { headers: { 'X-Requested-With': 'XMLHttpRequest' } }
                );
                const d = await resp.json();

                if (d.error) {
                    bodyEl.innerHTML = `<p class="text-danger small mb-0">${d.error}</p>`;
                    return;
                }

                const catCls  = catMap[d.exp_category]    || 'bg-secondary-subtle text-secondary';
                const statCls = statusMap[d.record_status] || 'bg-secondary-subtle text-secondary';

                const doseLine = (label, key) => {
                    const dose = (d.doses || {})[key];
                    if (!dose || !dose.date) return '';
                    return `<div class="d-flex justify-content-between border-bottom py-1 small">
                                <span class="text-muted">${label}</span>
                                <span class="text-dark">${dose.date}${dose.brand ? ' — ' + dose.brand : ''}${dose.site ? ' (' + dose.site + ')' : ''}</span>
                            </div>`;
                };
                const doseHtml = [
                    doseLine('Day 0', 'Day 0'),
                    doseLine('Day 3', 'Day 3'),
                    doseLine('Day 7', 'Day 7'),
                    doseLine('Day 21/28', 'Day 21/28'),
                ].join('');

                bodyEl.innerHTML = `
                    <div class="d-flex justify-content-between align-items-start mb-3">
                        <div>
                            <div class="fw-bold text-dark fs-5">${d.patient_name}</div>
                            <div class="text-muted small font-monospace">${d.patient_no}</div>
                        </div>
                        <div class="d-flex gap-1">
                            <span class="badge rounded-pill px-2 py-1 ${catCls}">Cat. ${d.exp_category}</span>
                            <span class="badge rounded-pill px-2 py-1 ${statCls}">${d.record_status}</span>
                        </div>
                    </div>
                    <div class="row g-2 small mb-3">
                        <div class="col-6"><span class="text-muted">Date of Birth:</span> ${d.dob || '—'}</div>
                        <div class="col-6"><span class="text-muted">Gender:</span> ${d.gender || '—'}</div>
                        <div class="col-6"><span class="text-muted">Branch:</span> ${d.initial_branch || '—'}</div>
                        <div class="col-6"><span class="text-muted">Transferred:</span> ${d.transferred_branch || '—'}</div>
                        <div class="col-6"><span class="text-muted">Date of Exposure:</span> ${d.date_exposure || '—'}</div>
                        <div class="col-6"><span class="text-muted">Prophylaxis:</span> ${d.pro_designation || '—'}</div>
                        <div class="col-6"><span class="text-muted">Type of Exposure:</span> ${d.type_exposure || '—'}</div>
                        <div class="col-6"><span class="text-muted">Source of Exposure:</span> ${d.source_exposure || '—'}</div>
                        <div class="col-6"><span class="text-muted">Bite Location:</span> ${d.bite_location || '—'}</div>
                        <div class="col-6"><span class="text-muted">Place of Exposure:</span> ${d.place_exposure || '—'}</div>
                        <div class="col-6"><span class="text-muted">Animal Status:</span> ${d.animal_status || '—'}</div>
                        <div class="col-12"><span class="text-muted">Remarks:</span> ${d.remarks || '—'}</div>
                    </div>
                    <h6 class="text-secondary fw-bold small text-uppercase border-top pt-2 mb-2">Vaccination Doses</h6>
                    ${doseHtml || '<div class="text-muted small">No doses recorded.</div>'}
                `;
            } catch (err) {
                bodyEl.innerHTML = '<p class="text-danger small mb-0">Failed to load vaccination details.</p>';
            }
        }
            });
        }

        // ── Delete Record Modal ───────────────────────────────────────────────

        const deleteRecordModal = document.getElementById('deleteRecordModal');
        if (deleteRecordModal) {
            deleteRecordModal.addEventListener('show.bs.modal', function (event) {
                const btn = event.relatedTarget;
                document.getElementById('del_record_id').value          = btn.getAttribute('data-record-id');
                document.getElementById('del_record_name').textContent  = btn.getAttribute('data-name');
                document.getElementById('del_patient_no').textContent   = btn.getAttribute('data-patient-no');
            });
            const delForm = document.getElementById('deleteRecordForm');
            const delBtn  = document.getElementById('deleteRecordConfirmBtn');
            if (delForm && delBtn) {
                delForm.addEventListener('submit', function () {
                    delBtn.disabled  = true;
                    delBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Deleting…';
                });
            }
        }
        // ══════════════════════════════════════════════════════════════════════
        // BULK SELECT + DELETE (patient table)
        // ══════════════════════════════════════════════════════════════════════
        const selectAllPatients            = document.getElementById('selectAllPatientsCheckbox');
        const bulkActionsBtn                = document.getElementById('bulkActionsBtn');
        const bulkDeletePatientsBtn          = document.getElementById('bulkDeletePatientsBtn');
        const bulkDeletePatientsModalEl      = document.getElementById('bulkDeletePatientsModal');
        const bulkDeletePatientsForm         = document.getElementById('bulkDeletePatientsForm');
        const bulkDeletePatientsConfirmBtn   = document.getElementById('bulkDeletePatientsConfirmBtn');

        function getCheckedPatientBoxes() {
            return [...document.querySelectorAll('.row-checkbox-patient:checked')];
        }
        function updateBulkPatientState() {
            const checked = getCheckedPatientBoxes();
            const total   = document.querySelectorAll('.row-checkbox-patient').length;
            if (bulkActionsBtn) bulkActionsBtn.disabled = checked.length === 0;
            if (selectAllPatients) {
                selectAllPatients.checked       = checked.length > 0 && checked.length === total;
                selectAllPatients.indeterminate = checked.length > 0 && checked.length < total;
            }
            document.querySelectorAll('.row-checkbox-patient').forEach(function (cb) {
                cb.closest('tr').classList.toggle('table-active', cb.checked);
            });
        }
        if (selectAllPatients) {
            selectAllPatients.addEventListener('change', function () {
                document.querySelectorAll('.row-checkbox-patient').forEach(cb => cb.checked = selectAllPatients.checked);
                updateBulkPatientState();
            });
        }
        document.querySelectorAll('.row-checkbox-patient').forEach(cb => cb.addEventListener('change', updateBulkPatientState));

        if (bulkDeletePatientsBtn) {
            bulkDeletePatientsBtn.addEventListener('click', function (e) {
                e.preventDefault();
                const checked = getCheckedPatientBoxes();
                if (!checked.length) return;

                document.getElementById('bulkDeletePatientsCount').textContent = checked.length;
                const nameList = document.getElementById('bulkDeletePatientsNameList');
                nameList.innerHTML = '';
                checked.forEach(function (cb) {
                    const li = document.createElement('li');
                    li.textContent = cb.getAttribute('data-name') + ' (' + cb.getAttribute('data-patient-no') + ')';
                    nameList.appendChild(li);
                });
                document.getElementById('bulkDeletePatientsIds').value = checked.map(cb => cb.value).join(',');

                bootstrap.Modal.getOrCreateInstance(bulkDeletePatientsModalEl).show();
            });
        }
        if (bulkDeletePatientsForm && bulkDeletePatientsConfirmBtn) {
            bulkDeletePatientsForm.addEventListener('submit', function () {
                bulkDeletePatientsConfirmBtn.disabled  = true;
                bulkDeletePatientsConfirmBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Deleting…';
            });
        }

        // ── Search clear ──────────────────────────────────────────────────────
        const clearBtn    = document.getElementById('patientSearchClear');
        const searchInput = document.getElementById('patientSearchInput');
        if (clearBtn && searchInput) {
            clearBtn.addEventListener('click', function (e) {
                e.preventDefault();
                searchInput.value = '';
                searchInput.closest('form').submit();
            });
        }

        // ── Save record spinner ───────────────────────────────────────────────
        // const saveBtn = document.getElementById('saveRecordBtn');
        // const recForm = document.getElementById('patientRecordForm');
        // if (saveBtn && recForm) {
        //     recForm.addEventListener('submit', function () {
        //         saveBtn.disabled  = true;
        //         saveBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Saving…';
        //     });
        // }
        // ── Form validation + save spinner (attached ONCE) ─────────────────────
            const saveBtn = document.getElementById('saveRecordBtn');
            const recForm = document.getElementById('patientRecordForm');

            if (saveBtn && recForm) {
            recForm.addEventListener('submit', function (e) {
                syncConditionalRequired(recForm);

                nameInput.value = normalizeName(nameInput.value);
                validateNameField(true);

                let valid = true;
                if (!recForm.checkValidity()) {
                    valid = false;
                }
                recForm.classList.add('was-validated');

                const ageEl    = document.getElementById('ageDisplay');
                const ageError = document.getElementById('ageError');
                const ageOk    = ageEl.value.trim() !== '';
                ageError.style.display = ageOk ? 'none' : '';
                if (!ageOk) valid = false;

                const contactHidden = document.getElementById('patient_contact');
                contactTouched = true;
                validateContactLive();
                const contactOk = contactHidden.value.trim() !== '';
                if (!contactOk) valid = false;

                const catChecked = recForm.querySelector('input[name="expCategory"]:checked');
                const catError    = document.getElementById('catCategoryError');
                catError.style.display = catChecked ? 'none' : '';
                if (!catChecked) valid = false;

                const proChecked = recForm.querySelector('input[name="proDesignation"]:checked');
                const proError    = document.getElementById('proDesignationError');
                proError.style.display = proChecked ? 'none' : '';
                if (!proChecked) valid = false;

                const rigVisible = rigSection.style.display !== 'none';
                const rigChecked = recForm.querySelector('input[name="rigType"]:checked');
                rigTypeError.style.display = (!rigVisible || rigChecked) ? 'none' : '';
                if (rigVisible && !rigChecked) valid = false;

                // Stock sufficiency — authoritative check at submit time
                const stockCheck = refreshStockValidation();
                if (!stockCheck.valid) {
                    valid = false;
                }

                // Dose completeness — a partially filled dose row must not submit
                const doseGroupCheck = validateDoseGroups(recForm);
                if (!doseGroupCheck.valid) {
                    valid = false;
                }

                // Booster history — only required when Booster category is selected
                const boosterVisible = boosterHistorySection.style.display !== 'none';
                let boosterOk = true;
                if (boosterVisible) {
                    const lastArv   = document.getElementById('lastArvDateInput');
                    const prevBrand = document.getElementById('prevArvBrandInput');
                    boosterOk = lastArv.value.trim() !== '' && prevBrand.value.trim() !== '';
                    lastArv.classList.toggle('is-invalid', lastArv.value.trim() === '');
                    prevBrand.classList.toggle('is-invalid', prevBrand.value.trim() === '');
                    if (!boosterOk) valid = false;
                }

                // Show/hide the stock/completeness summary banner regardless of outcome
                const stockAlert = document.getElementById('stockValidationAlert');
                const allMessages = [...doseGroupCheck.messages, ...stockCheck.messages];
                if (allMessages.length) {
                    stockAlert.style.display = '';
                    stockAlert.innerHTML = '<i class="fa-solid fa-triangle-exclamation me-1"></i>' + allMessages.join('<br>');
                } else {
                    stockAlert.style.display = 'none';
                }

                if (!valid) {
                    e.preventDefault();
                    e.stopPropagation();

                    const firstInvalid = Array.from(recForm.querySelectorAll(':invalid'))
                        .find(el => el.offsetParent !== null);
                    if (firstInvalid) {
                        firstInvalid.scrollIntoView({ behavior: 'smooth', block: 'center' });
                        firstInvalid.focus();
                    } else if (allMessages.length) {
                        stockAlert.scrollIntoView({ behavior: 'smooth', block: 'center' });
                    }
                    return;
                }

                const isNewMode = recForm.querySelector('input[name="action"]').value === 'save_record';
                const nm = normalizeName(nameInput.value);
                if (isNewMode && !isExistingPatient && confirmedNewName !== nm) {
                    e.preventDefault(); e.stopPropagation();
                    saveBtn.disabled = true;
                    fetchMatches(nm).then(function (matches) {
                        saveBtn.disabled = false;
                        if (matches.length) {
                            renderMatches(matches);
                            matchPanel.scrollIntoView({ behavior: 'smooth', block: 'center' });
                        } else {
                            confirmedNewName = nm;
                            recForm.requestSubmit(saveBtn);
                        }
                    }).catch(function () {
                        saveBtn.disabled = false;
                        alert('Could not check for existing patients. Please try again.');
                    });
                    return;
                }

                saveBtn.disabled  = true;
                saveBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Saving…';
            });
        }
    // ── Explicitly exempt these fields from any HTML5 constraint validation ──
    const exemptSelectors = [
        'select[name="transferred_branch"]',
        'select[name="record_status"]',
        'select[name="animal_status"]',
        'input[name="remarks"]',
        '[name^="dose_day0_"]', '[name^="dose_day3_"]', '[name^="dose_day7_"]', '[name^="dose_day21_"]'
    ];
    exemptSelectors.forEach(sel => {
        recForm.querySelectorAll(sel).forEach(el => {
            el.removeAttribute('required');
            el.setCustomValidity(''); // clear any stale constraint state
        });
    });
        // ── Auto-dismiss success alert ────────────────────────────────────────
        <?php if ($add_success !== ''): ?>
        setTimeout(function () {
            const el = document.querySelector('.alert-success');
            if (el) { el.classList.remove('show'); setTimeout(() => el.remove(), 300); }
        }, 2500);
        <?php endif; ?>

        });
    </script>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>

    <style>

        /* ── Status badges ──────────────────────────────────────────────── */
        .badge-ongoing    { background-color:#fff3cd; color:#856404; border:1px solid #ffc107; }
        .badge-completed  { background-color:#d1e7dd; color:#0f5132; border:1px solid #198754; }
        .badge-incomplete { background-color:#f8d7da; color:#842029; border:1px solid #dc3545; }

        /* ── Category badges ────────────────────────────────────────────── */
        .badge-cat-i       { background-color:#e2e3e5; color:#41464b; border:1px solid #adb5bd; }
        .badge-cat-ii      { background-color:#cff4fc; color:#055160; border:1px solid #0dcaf0; }
        .badge-cat-iii     { background-color:#f8d7da; color:#842029; border:1px solid #dc3545; }
        .badge-cat-booster { background-color:#e8d5f5; color:#6f2da8; border:1px solid #9b59b6; }

        /* ── Modal ──────────────────────────────────────────────────────── */
        #newRecordModal .modal-dialog { max-width: 90vw; }
        #newRecordModal .modal-body   { max-height: calc(100vh - 220px); overflow-y: auto; }

        /* ── History banner inside modal ────────────────────────────────── */
        #existingPatientBanner { display:none; }
        .history-pill {
            cursor: pointer;
            transition: background .15s;
        }
        .history-pill:hover { filter: brightness(.94); }

        /* ── Vaccination timeline ───────────────────────────────────────── */
        .vax-timeline { border-left:2px solid #dee2e6; padding-left:1.25rem; margin-left:.5rem; }
        .vax-dot {
            position:absolute; width:22px; height:22px;
            left:-25px; top:10px;
            border-radius:50%;
            display:flex; align-items:center; justify-content:center;
            font-size:10px;
        }

        /* ── Table row ──────────────────────────────────────────────────── */
        .patient-row { cursor:default; }
        .patient-row:hover td { background-color:#f8f9fa; }

        /* ── History tab in view modal ──────────────────────────────────── */
        .vaccination-card {
            border:1px solid #e9ecef;
            border-radius:.5rem;
            padding:.75rem 1rem;
            margin-bottom:.6rem;
            background:#fff;
            transition: box-shadow .15s;
        }
        .vaccination-card:hover { box-shadow:0 2px 8px rgba(0,0,0,.08); }

        /* ── Exempt fields: never show Bootstrap validation styling ──────────── */
        .was-validated #transferredBranchSelect:valid,
        .was-validated #transferredBranchSelect:invalid,
        .was-validated #recordStatusSelect:valid,
        .was-validated #recordStatusSelect:invalid,
        .was-validated #animalStatusSelect:valid,
        .was-validated #animalStatusSelect:invalid,
        .was-validated #remarksInput:valid,
        .was-validated #remarksInput:invalid,
        .was-validated .vax-timeline input:valid,
        .was-validated .vax-timeline input:invalid,
        .was-validated .vax-timeline select:valid,
        .was-validated .vax-timeline select:invalid {
            border-color: #ced4da !important;
            background-image: none !important;
            box-shadow: none !important;
        }
        .dose-locked {
        background: #f8f9fa;
        border-radius: .5rem;
        padding: .5rem;
        margin-left: -.5rem;
        margin-right: -.5rem;
    }
    .dose-locked select,
    .dose-locked input {
        cursor: not-allowed;
    }
    .dose-locked-badge { font-size: .68rem; vertical-align: middle; }

    /* ── Schedule labels (match the reminder email rules) ───────────── */
    .badge-sched-yellow { background-color:#fff3cd; color:#856404; border:1px solid #ffc107; font-weight:600; }
    .badge-sched-red    { background-color:#f8d7da; color:#842029; border:1px solid #dc3545; font-weight:600; }
    .patient-row.sched-row-yellow td:first-child { box-shadow: inset 4px 0 0 #ffc107; }
    .patient-row.sched-row-red    td:first-child { box-shadow: inset 4px 0 0 #dc3545; }
    </style>
</body>
</html>