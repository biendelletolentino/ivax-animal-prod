<?php
// staff/staff_dashboard.php — Staff overview: quick actions + branch analytics
require_once __DIR__ . '/../auth/guard.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/blind_index.php';
require_once __DIR__ . '/../config/scheduled_tasks.php';

guard_require_role('Staff');

// Staff is always locked to their own branch (same pattern as staff_patient_record.php)
$caller_branch = $_SESSION['branch'] ?? '';
$full_name     = $_SESSION['full_name'] ?? 'Staff';

$db = getDBConnection();
runScheduledTasksIfDue($db);

// ══════════════════════════════════════════════════════════════════════════════
// Date range filter — Today / 7 days / 30 days / 3 months / 6 months / 1 year / custom
// (same behaviour as admin_dashboard.php)
// ══════════════════════════════════════════════════════════════════════════════
function resolveDateRange(string $range, string $customStart, string $customEnd): array {
    $today = new DateTime('today');

    switch ($range) {
        case 'today':
            $start = (clone $today)->setTime(0, 0, 0);
            $end   = (clone $today)->setTime(23, 59, 59);
            $label = 'Today';
            break;

        case '7d':
            $start = (clone $today)->modify('-6 days')->setTime(0, 0, 0);
            $end   = (clone $today)->setTime(23, 59, 59);
            $label = 'Last 7 Days';
            break;

        case '3m':
            $start = (clone $today)->modify('-3 months')->modify('+1 day')->setTime(0, 0, 0);
            $end   = (clone $today)->setTime(23, 59, 59);
            $label = 'Last 3 Months';
            break;

        case '6m':
            $start = (clone $today)->modify('-6 months')->modify('+1 day')->setTime(0, 0, 0);
            $end   = (clone $today)->setTime(23, 59, 59);
            $label = 'Last 6 Months';
            break;

        case '1y':
            $start = (clone $today)->modify('-1 year')->modify('+1 day')->setTime(0, 0, 0);
            $end   = (clone $today)->setTime(23, 59, 59);
            $label = 'Last 1 Year';
            break;

        case 'custom':
            try {
                $s = new DateTime($customStart !== '' ? $customStart : 'today');
            } catch (Exception $e) {
                $s = clone $today;
            }
            try {
                $e = new DateTime($customEnd !== '' ? $customEnd : 'today');
            } catch (Exception $ex) {
                $e = clone $today;
            }
            if ($s > $e) { [$s, $e] = [$e, $s]; }
            $start = (clone $s)->setTime(0, 0, 0);
            $end   = (clone $e)->setTime(23, 59, 59);
            $label = $start->format('M j, Y') . ' – ' . $end->format('M j, Y');
            break;

        case '30d':
        default:
            $range = '30d';
            $start = (clone $today)->modify('-29 days')->setTime(0, 0, 0);
            $end   = (clone $today)->setTime(23, 59, 59);
            $label = 'Last 30 Days';
            break;
    }

    $spanDays  = (int) (clone $start)->setTime(0, 0, 0)->diff((clone $end)->setTime(0, 0, 0))->days + 1;
    $prevEnd   = (clone $start)->modify('-1 day')->setTime(23, 59, 59);
    $prevStart = (clone $prevEnd)->modify('-' . ($spanDays - 1) . ' days')->setTime(0, 0, 0);

    return [$start, $end, $prevStart, $prevEnd, $label, $range, $spanDays];
}

$range_param  = strtolower(trim($_GET['range'] ?? '30d'));
$custom_start = trim($_GET['start'] ?? '');
$custom_end   = trim($_GET['end'] ?? '');

[$range_start, $range_end, $prev_start, $prev_end, $range_label, $range_param, $range_span_days] =
    resolveDateRange($range_param, $custom_start, $custom_end);

$range_start_d = $range_start->format('Y-m-d');
$range_end_d   = $range_end->format('Y-m-d');

$range_start_dt = $range_start->format('Y-m-d H:i:s');
$range_end_dt   = $range_end->format('Y-m-d H:i:s');

// Preserves the active range across the dropdown links (no branch param for staff).
function buildFilterUrl(array $overrides, string $range_param, string $custom_start, string $custom_end): string {
    $params = [];
    if ($range_param !== '30d') $params['range'] = $range_param;
    if ($range_param === 'custom') {
        if ($custom_start !== '') $params['start'] = $custom_start;
        if ($custom_end !== '')   $params['end']   = $custom_end;
    }
    $params = array_merge($params, $overrides);
    $params = array_filter($params, fn($v) => $v !== '' && $v !== null);
    return '?' . http_build_query($params);
}

// ── Known enumerations + their blind indexes ──────────────────────────────────
$statuses   = ['Ongoing', 'Completed', 'Incomplete'];
$categories = ['I', 'II', 'III', 'Booster'];

$status_idx = [];
foreach ($statuses as $s) $status_idx[$s] = BlindIndex::of($s, 'record_status');

$category_idx = [];
foreach ($categories as $c) $category_idx[$c] = BlindIndex::of($c, 'exp_category');

$status_colors   = ['Ongoing' => '#ffc107', 'Completed' => '#198754', 'Incomplete' => '#dc3545'];
$category_colors = ['I' => '#adb5bd', 'II' => '#0dcaf0', 'III' => '#dc3545', 'Booster' => '#9b59b6'];
$brand_colors    = ['Verorab' => '#0d6efd', 'Abhayrab' => '#6610f2', 'RabAvert' => '#20c997', 'ChiroRab' => '#fd7e14', 'VaxiRab N' => '#d63384'];

// ── Patient counts (branch-scoped, blind index — no full decryption) ─────────
$status_counts   = array_fill_keys($statuses, 0);
$category_counts = array_fill_keys($categories, 0);
$total_records     = 0;
$total_transferred  = 0;

try {
    $regIdx   = BlindIndex::of($caller_branch, 'branch_scope');
    $transIdx = BlindIndex::of($caller_branch, 'transferred_branch');

    $stmt = $db->prepare(
        "SELECT COUNT(DISTINCT patient_no) AS cnt FROM patient_record
         WHERE branch_scope_idx = ? AND created_at BETWEEN ? AND ?"
    );
    $stmt->bind_param('sss', $regIdx, $range_start_dt, $range_end_dt);
    $stmt->execute();
    $total_records = (int) ($stmt->get_result()->fetch_assoc()['cnt'] ?? 0);
    $stmt->close();

    $stmt = $db->prepare(
        "SELECT COUNT(DISTINCT patient_no) AS cnt FROM patient_record
         WHERE transferred_branch_idx = ? AND created_at BETWEEN ? AND ?"
    );
    $stmt->bind_param('sss', $transIdx, $range_start_dt, $range_end_dt);
    $stmt->execute();
    $total_transferred = (int) ($stmt->get_result()->fetch_assoc()['cnt'] ?? 0);
    $stmt->close();

    foreach ($statuses as $s) {
        $sIdx = $status_idx[$s];
        $stmt = $db->prepare(
            "SELECT COUNT(*) AS cnt FROM patient_record
             WHERE (branch_scope_idx = ? OR transferred_branch_idx = ?)
               AND record_status_idx = ?
               AND created_at BETWEEN ? AND ?"
        );
        $stmt->bind_param('sssss', $regIdx, $transIdx, $sIdx, $range_start_dt, $range_end_dt);
        $stmt->execute();
        $status_counts[$s] = (int) ($stmt->get_result()->fetch_assoc()['cnt'] ?? 0);
        $stmt->close();
    }

    foreach ($categories as $c) {
        $cIdx = $category_idx[$c];
        $stmt = $db->prepare(
            "SELECT COUNT(*) AS cnt FROM patient_record
             WHERE (branch_scope_idx = ? OR transferred_branch_idx = ?)
               AND exp_category_idx = ?
               AND created_at BETWEEN ? AND ?"
        );
        $stmt->bind_param('sssss', $regIdx, $transIdx, $cIdx, $range_start_dt, $range_end_dt);
        $stmt->execute();
        $category_counts[$c] = (int) ($stmt->get_result()->fetch_assoc()['cnt'] ?? 0);
        $stmt->close();
    }
} catch (Exception $e) {
    error_log('staff_dashboard — patient count error: ' . $e->getMessage());
}

$total_patients_scope = $total_records + $total_transferred;

// ── ARV Stock for this branch only ─────────────────────────────────────────
$all_arv_brands   = ['Verorab', 'Abhayrab', 'RabAvert', 'ChiroRab', 'VaxiRab N'];
$stock_by_brand   = array_fill_keys($all_arv_brands, 0);
$stock_total      = 0;
$low_stock_brands = [];

try {
    $res = $db->query("SELECT branch_name, brand_name, quantity FROM arv_stocks");
    while ($res && $row = $res->fetch_assoc()) {
        $b = Encryption::decrypt($row['branch_name']) ?? '';
        if ($b !== $caller_branch || !in_array($row['brand_name'], $all_arv_brands, true)) continue;
        $qty = (int) $row['quantity'];
        $stock_by_brand[$row['brand_name']] = $qty;
        $stock_total += $qty;
    }
    foreach ($stock_by_brand as $brand => $qty) {
        if ($qty < 10) $low_stock_brands[$brand] = $qty;
    }
} catch (Exception $e) {
    error_log('staff_dashboard — stock fetch error: ' . $e->getMessage());
}

// ── Recent records at this branch (most recently added/updated) ─────────────
$recent_records = [];
try {
    $regIdx   = BlindIndex::of($caller_branch, 'branch_scope');
    $transIdx = BlindIndex::of($caller_branch, 'transferred_branch');

    $stmt = $db->prepare(
        "SELECT patient_no, patient_name, exp_category, record_status, created_at
         FROM   patient_record
         WHERE  (branch_scope_idx = ? OR transferred_branch_idx = ?)
           AND  created_at BETWEEN ? AND ?
         ORDER BY created_at DESC
         LIMIT 5"
    );
    $stmt->bind_param('ssss', $regIdx, $transIdx, $range_start_dt, $range_end_dt);
    $stmt->execute();
    $rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $stmt->close();

    foreach ($rows as $r) {
        $recent_records[] = [
            'patient_no'    => $r['patient_no'],
            'patient_name'  => Encryption::decrypt($r['patient_name']) ?? '—',
            'exp_category'  => Encryption::decrypt($r['exp_category']) ?? '—',
            'record_status' => Encryption::decrypt($r['record_status']) ?? '—',
            'created_at'    => $r['created_at'],
        ];
    }
} catch (Exception $e) {
    error_log('staff_dashboard — recent records error: ' . $e->getMessage());
}

// ── Scheduled Patients Today: next pending dose is due today ────────────────
// Mirrors cron/send_vaccination_reminders.php; scoped to this staff's branch.
if (!function_exists('dashboardDoseSchedule')) {
    function dashboardDoseSchedule(string $category): array {
        if ($category === 'I')       return [];
        if ($category === 'Booster') return ['Day 0' => 0, 'Day 3' => 3];
        return ['Day 0' => 0, 'Day 3' => 3, 'Day 7' => 7, 'Day 21/28' => 21];
    }
}

$scheduled_today = [];
$today_str       = (new DateTime('today'))->format('Y-m-d');

try {
    $regIdx     = BlindIndex::of($caller_branch, 'branch_scope');
    $transIdx   = BlindIndex::of($caller_branch, 'transferred_branch');
    $ongoingIdx = $status_idx['Ongoing'];

    $stmt = $db->prepare("
        SELECT pr.id, pr.patient_no, pr.patient_name, pr.contact, pr.exp_category,
               pr.date_exposure, pr.transferred_branch
        FROM   patient_record pr
        INNER JOIN (
            SELECT patient_name_idx, MAX(created_at) AS latest_at
            FROM   patient_record
            GROUP BY patient_name_idx
        ) latest ON pr.patient_name_idx = latest.patient_name_idx
                AND pr.created_at      = latest.latest_at
        WHERE  pr.record_status_idx = ?
          AND  (pr.branch_scope_idx = ? OR pr.transferred_branch_idx = ?)
    ");
    $stmt->bind_param('sss', $ongoingIdx, $regIdx, $transIdx);
    $stmt->execute();
    $sched_rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $stmt->close();

    $doseStmt = $db->prepare("SELECT dose_label, dose_date FROM vaccination_doses WHERE record_id = ?");

    foreach ($sched_rows as $row) {
        $category = Encryption::decrypt($row['exp_category']) ?? '';
        $schedule = dashboardDoseSchedule($category);
        if (empty($schedule)) continue;

        $dateExp = $row['date_exposure'] ? (Encryption::decrypt($row['date_exposure']) ?? '') : '';

        $doseStmt->bind_param('s', $row['id']);
        $doseStmt->execute();
        $doseRows = $doseStmt->get_result()->fetch_all(MYSQLI_ASSOC);

        $administered = [];
        $baseline     = $dateExp;
        foreach ($doseRows as $d) {
            if ($d['dose_date'] !== null) $administered[$d['dose_label']] = $d['dose_date'];
            if ($d['dose_label'] === 'Day 0' && $d['dose_date'] !== null) $baseline = $d['dose_date'];
        }
        if ($baseline === '') continue;

        foreach ($schedule as $label => $offsetDays) {
            if (isset($administered[$label])) continue;

            try {
                $due = (new DateTime($baseline))->modify("+{$offsetDays} days")->format('Y-m-d');
            } catch (Exception $e) { break; }

            if ($due === $today_str) {
                $scheduled_today[] = [
                    'patient_no'  => $row['patient_no'],
                    'name'        => Encryption::decrypt($row['patient_name']) ?? '',
                    'contact'     => $row['contact'] ? (Encryption::decrypt($row['contact']) ?? '') : '',
                    'category'    => $category,
                    'dose'        => $label,
                    'transferred' => $row['transferred_branch'] ? (Encryption::decrypt($row['transferred_branch']) ?? '') : '',
                ];
            }
            break;
        }
    }
    $doseStmt->close();

    usort($scheduled_today, fn($a, $b) => strcasecmp($a['name'], $b['name']));
} catch (Exception $e) {
    error_log('staff_dashboard — scheduled today error: ' . $e->getMessage());
}

// ── JSON payloads for Chart.js ────────────────────────────────────────────────
$json_flags = JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP;

$chart_records_vs_transferred = [
    'labels' => ['Records at Branch', 'Transferred In'],
    'data'   => [$total_records, $total_transferred],
];
$chart_status = [
    'labels' => array_keys($status_counts),
    'data'   => array_values($status_counts),
    'colors' => array_values($status_colors),
];
$chart_category = [
    'labels' => array_keys($category_counts),
    'data'   => array_values($category_counts),
    'colors' => array_values($category_colors),
];
$chart_stock = [
    'labels' => array_keys($stock_by_brand),
    'data'   => array_values($stock_by_brand),
    'colors' => array_values($brand_colors),
];

$status_badge_class = [
    'Ongoing'    => 'badge-ongoing',
    'Completed'  => 'badge-completed',
    'Incomplete' => 'badge-incomplete',
];
$cat_badge_class = [
    'I'       => 'badge-cat-i',
    'II'      => 'badge-cat-ii',
    'III'     => 'badge-cat-iii',
    'Booster' => 'badge-cat-booster',
];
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
    <link rel="stylesheet" href="staff.css">
    <link rel="stylesheet" href="../mobile-optimizations.css">
</head>
<body>

    <?php include 'staff-sidebar.php'; ?>

    <div class="main-wrapper">
        <?php include 'staff-header.php'; ?>

        <div class="container-fluid px-4 py-3 overflow-y-auto" style="height: calc(100vh - 60px);">

            <div class="d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-3 mb-4">
                <div>
                    <h4 class="fw-bold text-dark mb-1">
                        <i class="fa-solid fa-house me-2 text-primary"></i>Welcome, <?= htmlspecialchars($full_name) ?>
                    </h4>
                    <p class="text-muted small mb-0">
                        Overview for <strong><?= htmlspecialchars($caller_branch) ?></strong>.
                    </p>
                </div>

                <div class="d-flex flex-wrap gap-2">
                    <!-- ── Date range filter ─────────────────────────────── -->
                    <div class="dropdown">
                        <button class="btn dropdown-toggle px-3 <?= $range_param !== '30d' ? 'btn-primary' : 'btn-outline-secondary bg-white text-dark border-secondary-subtle' ?>"
                                type="button" data-bs-toggle="dropdown">
                            <i class="fa-regular fa-calendar me-1"></i><?= htmlspecialchars($range_label) ?>
                        </button>
                        <ul class="dropdown-menu dropdown-menu-end p-2" style="min-width: 260px;">
                            <?php
                            $range_options = ['today' => 'Today', '7d' => 'Last 7 Days', '30d' => 'Last 30 Days', '3m' => 'Last 3 Months', '6m' => 'Last 6 Months', '1y' => 'Last 1 Year'];
                            foreach ($range_options as $key => $lbl):
                                $url = buildFilterUrl(['range' => $key === '30d' ? '' : $key, 'start' => '', 'end' => ''], $range_param, $custom_start, $custom_end);
                            ?>
                                <li><a class="dropdown-item rounded <?= $range_param === $key ? 'active' : '' ?>" href="<?= htmlspecialchars($url) ?>"><?= $lbl ?></a></li>
                            <?php endforeach; ?>
                            <li><hr class="dropdown-divider"></li>
                            <li class="px-2">
                                <form method="get" class="d-flex flex-column gap-2">
                                    <input type="hidden" name="range" value="custom">
                                    <label class="small text-muted fw-semibold mb-0">Custom range</label>
                                    <input type="date" name="start" class="form-control form-control-sm" value="<?= htmlspecialchars($range_param === 'custom' ? $range_start_d : '') ?>" required>
                                    <input type="date" name="end" class="form-control form-control-sm" value="<?= htmlspecialchars($range_param === 'custom' ? $range_end_d : '') ?>" required>
                                    <button type="submit" class="btn btn-sm btn-primary">Apply</button>
                                </form>
                            </li>
                        </ul>
                    </div>
                </div>
            </div>

            

            <!-- ── Low stock alert ────────────────────────────────────────── -->
            <?php if (!empty($low_stock_brands)): ?>
            <div class="alert alert-warning border-0 rounded-3 py-2 px-3 mb-3 small d-flex align-items-center gap-2">
                <i class="fa-solid fa-triangle-exclamation text-warning"></i>
                <span>
                    Low ARV stock at your branch:
                    <?php $parts = []; foreach ($low_stock_brands as $brand => $qty) $parts[] = "<strong>{$brand}</strong> ({$qty} left)"; ?>
                    <?= implode(', ', $parts) ?>. Contact your Admin to restock.
                </span>
            </div>
            <?php endif; ?>

            <!-- ── Summary cards ──────────────────────────────────────────── -->
            <div class="row g-3 mb-4">
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Patients In Scope</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($total_patients_scope) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Records at Branch</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($total_records) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Transferred In</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($total_transferred) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Total ARV Stock</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($stock_total) ?></div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- ── Quick Actions ───────────────────────────────────────────── -->
            <div class="card border-0 shadow-sm rounded-3 mb-4">
                <div class="card-body">
                    <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-bolt me-2 text-warning"></i>Quick Actions</h6>
                    <div class="row g-3">

                        <div class="col-6 col-md-3">
                            <a href="staff_patient_record.php?open=new_record" id="qaNewRecord"
                               class="d-flex flex-column align-items-center justify-content-center text-decoration-none rounded-3 border p-3 h-100 quick-action-card">
                                <i class="fa-solid fa-file-circle-plus fa-lg text-success mb-2"></i>
                                <span class="fw-semibold text-dark small text-center">New Patient Record</span>
                            </a>
                        </div>

                        <div class="col-6 col-md-3">
                            <a href="staff_patient_record.php"
                               class="d-flex flex-column align-items-center justify-content-center text-decoration-none rounded-3 border p-3 h-100 quick-action-card">
                                <i class="fa-solid fa-book-medical fa-lg text-primary mb-2"></i>
                                <span class="fw-semibold text-dark small text-center">View All Records</span>
                            </a>
                        </div>

                        <div class="col-6 col-md-3">
                            <a href="staff_patient_record.php?status=Ongoing"
                               class="d-flex flex-column align-items-center justify-content-center text-decoration-none rounded-3 border p-3 h-100 quick-action-card">
                                <i class="fa-solid fa-hourglass-half fa-lg text-warning mb-2"></i>
                                <span class="fw-semibold text-dark small text-center">Ongoing Cases</span>
                            </a>
                        </div>

                        <div class="col-6 col-md-3">
                            <a href="#" data-bs-toggle="modal" data-bs-target="#changeCredentialsModal"
                               class="d-flex flex-column align-items-center justify-content-center text-decoration-none rounded-3 border p-3 h-100 quick-action-card">
                                <i class="fa-solid fa-key fa-lg text-secondary mb-2"></i>
                                <span class="fw-semibold text-dark small text-center">Update My Credentials</span>
                            </a>
                        </div>

                    </div>

                    <!-- Quick search — jumps straight to the filtered records page -->
                    <form method="get" action="staff_patient_record.php" class="d-flex mt-3 position-relative" style="max-width:400px;">
                        <i class="fa-solid fa-magnifying-glass position-absolute top-50 start-0 translate-middle-y ms-3 text-muted" style="z-index:5;"></i>
                        <input type="text" name="q" class="form-control ps-5 border-secondary-subtle rounded-3"
                               placeholder="Quick search by patient no. or exact full name...">
                        <button type="submit" class="btn btn-primary ms-2 rounded-3 px-3">Search</button>
                    </form>
                </div>
            </div>

            <!-- ── Scheduled Patients Today ─────────────────────────────── -->
            <div class="card border-0 shadow-sm rounded-3 mb-4">
                <div class="card-body">
                    <div class="d-flex justify-content-between align-items-center mb-3">
                        <h6 class="fw-bold text-dark mb-0">
                            <i class="fa-solid fa-calendar-check me-2 text-success"></i>Scheduled Patients Today
                            <span class="text-muted fw-normal small ms-1">(<?= (new DateTime('today'))->format('M j, Y') ?>)</span>
                        </h6>
                        <span class="badge rounded-pill text-bg-success"><?= count($scheduled_today) ?></span>
                    </div>

                    <?php if (empty($scheduled_today)): ?>
                        <div class="text-center text-muted py-4">
                            <i class="fa-regular fa-calendar-xmark fa-2x mb-2 d-block"></i>
                            No patients are scheduled for a dose today.
                        </div>
                    <?php else: ?>
                        <div class="table-responsive" style="max-height: 320px; overflow-y: auto;">
                            <table class="table table-sm align-middle mb-0">
                                <thead class="table-light" style="position: sticky; top: 0; z-index: 1;">
                                    <tr>
                                        <th class="small text-secondary">Patient No.</th>
                                        <th class="small text-secondary">Name</th>
                                        <th class="small text-secondary">Contact</th>
                                        <th class="small text-secondary">Category</th>
                                        <th class="small text-secondary">Dose Due</th>
                                        <th class="small text-secondary text-center">Open</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($scheduled_today as $sp): ?>
                                    <tr>
                                        <td class="font-monospace small"><?= htmlspecialchars($sp['patient_no']) ?></td>
                                        <td class="fw-medium text-dark"><?= htmlspecialchars($sp['name']) ?></td>
                                        <td class="small text-secondary"><?= $sp['contact'] !== '' ? htmlspecialchars($sp['contact']) : '—' ?></td>
                                        <td>
                                            <span class="badge rounded-pill <?= $cat_badge_class[$sp['category']] ?? 'bg-secondary-subtle text-secondary' ?>">
                                                Cat. <?= htmlspecialchars($sp['category']) ?>
                                            </span>
                                        </td>
                                        <td><span class="badge text-bg-warning fw-semibold"><?= htmlspecialchars($sp['dose']) ?></span></td>
                                        <td class="text-center">
                                            <a href="staff_patient_record.php?q=<?= urlencode($sp['patient_no']) ?>"
                                               class="btn btn-sm btn-outline-secondary rounded-3" title="Open record">
                                                <i class="fa-solid fa-arrow-up-right-from-square fa-xs"></i>
                                            </a>
                                        </td>
                                    </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </div>
            </div>

            <!-- ── Charts ──────────────────────────────────────────────────── -->
            <div class="row g-3 mb-3">

                <div class="col-md-6 col-lg-4">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-users me-2 text-primary"></i>Records vs Transferred In</h6>
                            <div style="height:240px;"><canvas id="recordsVsTransferredChart"></canvas></div>
                        </div>
                    </div>
                </div>

                <div class="col-md-6 col-lg-4">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-clipboard-check me-2 text-success"></i>Record Status</h6>
                            <div style="height:240px;"><canvas id="statusChart"></canvas></div>
                        </div>
                    </div>
                </div>

                <div class="col-md-6 col-lg-4">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-triangle-exclamation me-2 text-warning"></i>Exposure Category</h6>
                            <div style="height:240px;"><canvas id="categoryChart"></canvas></div>
                        </div>
                    </div>
                </div>

                <div class="col-12">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-vial me-2 text-info"></i>Branch ARV Stock by Brand</h6>
                            <div style="height:260px;"><canvas id="stockChart"></canvas></div>
                        </div>
                    </div>
                </div>

            </div>

            <!-- ── Recent Records ──────────────────────────────────────────── -->
            <div class="card border-0 shadow-sm rounded-3 overflow-hidden">
                <div class="card-body">
                    <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-clock-rotate-left me-2 text-secondary"></i>Recently Added Records</h6>
                </div>
                <div class="table-responsive">
                    <table class="table align-middle mb-0 custom-staff-table">
                        <thead>
                            <tr>
                                <th class="text-secondary fw-semibold py-3 px-4">Patient No.</th>
                                <th class="text-secondary fw-semibold py-3">Patient Name</th>
                                <th class="text-secondary fw-semibold py-3">Category</th>
                                <th class="text-secondary fw-semibold py-3">Status</th>
                                <th class="text-secondary fw-semibold py-3">Added</th>
                                <th class="text-secondary fw-semibold py-3 text-center">Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if (empty($recent_records)): ?>
                            <tr>
                                <td colspan="6" class="p-0">
                                    <div class="d-flex flex-column justify-content-center align-items-center text-muted" style="height:140px;">
                                        <i class="fa-solid fa-folder-open fa-2x mb-2"></i>
                                        No records yet for this branch.
                                    </div>
                                </td>
                            </tr>
                            <?php else: ?>
                            <?php foreach ($recent_records as $r): ?>
                            <tr>
                                <td class="px-4 fw-medium font-monospace"><?= htmlspecialchars($r['patient_no']) ?></td>
                                <td class="fw-medium text-dark"><?= htmlspecialchars($r['patient_name']) ?></td>
                                <td>
                                    <span class="badge rounded-pill px-2 py-1 <?= $cat_badge_class[$r['exp_category']] ?? 'bg-secondary-subtle text-secondary' ?>">
                                        Cat. <?= htmlspecialchars($r['exp_category']) ?>
                                    </span>
                                </td>
                                <td>
                                    <span class="badge rounded-pill px-2 py-1 <?= $status_badge_class[$r['record_status']] ?? 'bg-secondary-subtle text-secondary' ?>">
                                        <?= htmlspecialchars($r['record_status']) ?>
                                    </span>
                                </td>
                                <td class="small text-secondary"><?= htmlspecialchars($r['created_at']) ?></td>
                                <td class="text-center">
                                    <a href="staff_patient_record.php?q=<?= urlencode($r['patient_no']) ?>"
                                       class="btn btn-sm btn-outline-secondary rounded-3" title="Open record">
                                        <i class="fa-solid fa-arrow-up-right-from-square fa-xs"></i>
                                    </a>
                                </td>
                            </tr>
                            <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>

        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chartjs-plugin-datalabels@2.2.0/dist/chartjs-plugin-datalabels.min.js"></script>
    
    <script>
        const CHART_RECORDS_VS_TRANSFERRED = <?= json_encode($chart_records_vs_transferred, $json_flags) ?>;
        const CHART_STATUS                 = <?= json_encode($chart_status, $json_flags) ?>;
        const CHART_CATEGORY               = <?= json_encode($chart_category, $json_flags) ?>;
        const CHART_STOCK                  = <?= json_encode($chart_stock, $json_flags) ?>;

        Chart.register(ChartDataLabels);
        Chart.defaults.font.family = "'Segoe UI', system-ui, sans-serif";

        // No hover / tooltips: every value is drawn on the chart when the page loads.
        const NO_HOVER = { events: [], animation: { duration: 600 } };

        // Pie legend entries carry the count, e.g. "Ongoing — 12"
        function pieLegendLabels(chart) {
            const ds = chart.data.datasets[0];
            return chart.data.labels.map((label, i) => ({
                text: `${label} — ${Number(ds.data[i]).toLocaleString()}`,
                fillStyle: Array.isArray(ds.backgroundColor) ? ds.backgroundColor[i] : ds.backgroundColor,
                strokeStyle: '#fff',
                lineWidth: 1,
                hidden: false,
                index: i
            }));
        }

        // Pie: count + percentage inside each slice
        const pieDataLabels = {
            color: '#fff',
            textAlign: 'center',
            font: { weight: 'bold', size: 12 },
            textStrokeColor: 'rgba(0,0,0,.35)',
            textStrokeWidth: 2,
            display: ctx => {
                const total = ctx.dataset.data.reduce((a, b) => a + (Number(b) || 0), 0);
                return total > 0 && (ctx.dataset.data[ctx.dataIndex] / total) >= 0.04;
            },
            formatter: (value, ctx) => {
                const total = ctx.dataset.data.reduce((a, b) => a + (Number(b) || 0), 0);
                const pct = total > 0 ? ((value / total) * 100).toFixed(1) : '0.0';
                return Number(value).toLocaleString() + '\n' + pct + '%';
            }
        };

        function makePie(canvasId, labels, data, colors) {
            new Chart(document.getElementById(canvasId), {
                type: 'pie',
                data: {
                    labels: labels,
                    datasets: [{ data: data, backgroundColor: colors, borderColor: '#fff', borderWidth: 2 }]
                },
                options: {
                    ...NO_HOVER,
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            position: 'bottom',
                            labels: { usePointStyle: true, generateLabels: pieLegendLabels }
                        },
                        tooltip: { enabled: false },
                        datalabels: pieDataLabels
                    }
                }
            });
        }

        // Bars: value at the end of every bar
        const barDataLabels = {
            anchor: 'end',
            align: 'end',
            offset: 2,
            clamp: true,
            color: '#212529',
            font: { weight: 'bold', size: 12 },
            formatter: v => Number(v).toLocaleString()
        };

        document.addEventListener('DOMContentLoaded', function () {

        // ── Pie charts ────────────────────────────────────────────────
        makePie('recordsVsTransferredChart',
                CHART_RECORDS_VS_TRANSFERRED.labels, CHART_RECORDS_VS_TRANSFERRED.data,
                ['#6c757d', '#0d6efd']);

        makePie('statusChart',
                CHART_STATUS.labels, CHART_STATUS.data, CHART_STATUS.colors);

        // ── Exposure Category (vertical bars) ─────────────────────────
        new Chart(document.getElementById('categoryChart'), {
            type: 'bar',
            data: {
                labels: CHART_CATEGORY.labels,
                datasets: [{
                    label: 'Patients',
                    data: CHART_CATEGORY.data,
                    backgroundColor: CHART_CATEGORY.colors,
                    borderRadius: 4,
                    maxBarThickness: 40,
                }]
            },
            options: {
                ...NO_HOVER,
                responsive: true,
                maintainAspectRatio: false,
                layout: { padding: { top: 22 } },
                plugins: {
                    legend: { display: false },
                    tooltip: { enabled: false },
                    datalabels: barDataLabels
                },
                scales: { y: { beginAtZero: true, grace: '10%', ticks: { precision: 0 } } }
            }
        });

        // ── Branch ARV Stock by Brand (horizontal bars) ───────────────
        new Chart(document.getElementById('stockChart'), {
            type: 'bar',
            data: {
                labels: CHART_STOCK.labels,
                datasets: [{
                    label: 'Quantity in Stock',
                    data: CHART_STOCK.data,
                    backgroundColor: CHART_STOCK.colors,
                    borderRadius: 4,
                    maxBarThickness: 50,
                }]
            },
            options: {
                ...NO_HOVER,
                responsive: true,
                maintainAspectRatio: false,
                indexAxis: 'y',
                layout: { padding: { right: 50 } },
                plugins: {
                    legend: { display: false },
                    tooltip: { enabled: false },
                    datalabels: {
                        ...barDataLabels,
                        formatter: v => Number(v).toLocaleString() + ' Stocks'
                    }
                },
                scales: { x: { beginAtZero: true, grace: '15%', ticks: { precision: 0 } } }
            }
        });

    });
    </script>

    <style>
        .quick-action-card {
            transition: box-shadow .15s, transform .15s, border-color .15s;
            border-color: #e9ecef !important;
        }
        .quick-action-card:hover {
            box-shadow: 0 2px 10px rgba(0,0,0,.08);
            border-color: #0d6efd !important;
            transform: translateY(-1px);
        }
        .badge-ongoing    { background-color:#fff3cd; color:#856404; border:1px solid #ffc107; }
        .badge-completed  { background-color:#d1e7dd; color:#0f5132; border:1px solid #198754; }
        .badge-incomplete { background-color:#f8d7da; color:#842029; border:1px solid #dc3545; }
        .badge-cat-i       { background-color:#e2e3e5; color:#41464b; border:1px solid #adb5bd; }
        .badge-cat-ii      { background-color:#cff4fc; color:#055160; border:1px solid #0dcaf0; }
        .badge-cat-iii     { background-color:#f8d7da; color:#842029; border:1px solid #dc3545; }
        .badge-cat-booster { background-color:#e8d5f5; color:#6f2da8; border:1px solid #9b59b6; }
    </style>
</body>
</html>