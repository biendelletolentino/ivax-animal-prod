<?php
// admin/admin_activity_logs.php — Patient login/logout activity log
require_once __DIR__ . '/../auth/guard.php';
guard_require_role('Admin');
require_once __DIR__ . '/../config/db.php';

$conn = getDBConnection();

// ── Filters (Patient only — no role switch) ───────────────────────────────
const ACTIVITY_ROLE = 'Patient';
$search = trim($_GET['search'] ?? '');

// Dates default to "today" on a fresh page load (no date params in the URL
// at all). If the form was submitted with the date fields left blank —
// i.e. the "View All Time" link, which sends date_from= and date_to=
// explicitly — that counts as the admin actively clearing the range, so
// we respect the blank value and show all-time instead of re-defaulting.
$datesProvided = array_key_exists('date_from', $_GET) || array_key_exists('date_to', $_GET);

// "Today" must match +08:00 (see migration.sql's SET time_zone = '+08:00'),
// computed directly off the raw UTC unix timestamp rather than via
// DateTimeZone('Asia/Manila') — some hosts have date.timezone / system clock
// misconfigured badly enough that timezone-database conversion gives the
// wrong day. time() is always true UTC regardless of ini settings, so adding
// a fixed 8-hour offset and formatting with gmdate() (which applies no
// timezone of its own) sidesteps that entirely.
const PH_OFFSET_SECONDS = 8 * 3600;
$today = gmdate('Y-m-d', time() + PH_OFFSET_SECONDS);

if ($datesProvided) {
    $dateFrom = trim($_GET['date_from'] ?? '');
    $dateTo   = trim($_GET['date_to']   ?? '');
} else {
    $dateFrom = $today;
    $dateTo   = $today;
}

// Validate dates (Y-m-d) — silently drop anything malformed rather than erroring
$isValidDate = fn(string $d): bool => $d !== '' && DateTime::createFromFormat('Y-m-d', $d) !== false;
if (!$isValidDate($dateFrom)) $dateFrom = '';
if (!$isValidDate($dateTo))   $dateTo   = '';

$isTodayView = ($dateFrom === $today && $dateTo === $today);

// Join to patient table to resolve the patient number (patient.patient_id)
// tied to the account that logged in. login_activity_log.user_id is the
// patient's UUID (patient.id), captured at login time — same key used
// elsewhere (e.g. upload-profile.php) to scope a session to its DB row.
$sql = "SELECT l.id, l.username, l.login_at, l.logout_at, p.patient_id AS patient_no
        FROM login_activity_log l
        LEFT JOIN patient p ON p.id = l.user_id
        WHERE l.role = ?";
$params = [ACTIVITY_ROLE];
$types  = 's';

if ($search !== '') {
    $sql .= " AND (l.username LIKE ? OR p.patient_id LIKE ?)";
    $params[] = '%' . $search . '%';
    $params[] = '%' . $search . '%';
    $types   .= 'ss';
}

if ($dateFrom !== '') {
    $sql .= " AND l.login_at >= ?";
    $params[] = $dateFrom . ' 00:00:00';
    $types   .= 's';
}

if ($dateTo !== '') {
    $sql .= " AND l.login_at <= ?";
    $params[] = $dateTo . ' 23:59:59';
    $types   .= 's';
}

$sql .= " ORDER BY l.login_at DESC LIMIT 200";

$stmt = $conn->prepare($sql);
$stmt->bind_param($types, ...$params);
$stmt->execute();
$logs = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
$stmt->close();

// ── Summary cards ──────────────────────────────────────────────────────────
$total_sessions  = count($logs);
$active_sessions = count(array_filter($logs, fn($l) => empty($l['logout_at'])));
$unique_patients = count(array_unique(array_column($logs, 'username')));

$conn->close();

$hasActiveFilters = ($search !== '' || $dateFrom !== '' || $dateTo !== '');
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

            <div class="mb-4">
                <h4 class="fw-bold text-dark mb-1">
                    <i class="fa-solid fa-rectangle-list me-2 text-primary"></i>Patient Activity Logs
                </h4>
                <p class="text-muted small mb-0">
                    login / logout session history for patient portal accounts.
                </p>
            </div>

            <!-- ── Today banner ─────────────────────────────────────────── -->
            <?php if ($isTodayView): ?>
            <div class="alert alert-info border-0 rounded-3 py-2 px-3 mb-3 small d-flex align-items-center justify-content-between gap-2">
                <span>
                    <i class="fa-solid fa-circle-info me-1"></i>
                    Showing sessions for <strong><?= htmlspecialchars(gmdate('F j, Y', time() + PH_OFFSET_SECONDS)) ?></strong> only.
                </span>
                <a href="?date_from=&date_to=<?= $search !== '' ? '&search=' . urlencode($search) : '' ?>"
                   class="text-decoration-none fw-semibold">
                    View All Time <i class="fa-solid fa-arrow-right ms-1"></i>
                </a>
            </div>
            <?php endif; ?>

            <!-- ── Summary cards ────────────────────────────────────────── -->
            <div class="row g-3 mb-4">
                <div class="col-6 col-md-4">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Total Sessions</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($total_sessions) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-4">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Active / Not Logged Out</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($active_sessions) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-4">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Unique Patients</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($unique_patients) ?></div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- ── Search + date filter bar ─────────────────────────────── -->
            <div class="card border-0 shadow-sm rounded-3 mb-3">
                <div class="card-body py-3 px-4">
                    <form class="row g-2 align-items-center" method="get">
                        <div class="col-12 col-md-4">
                            <div class="input-group">
                                <span class="input-group-text bg-white border-end-0">
                                    <i class="fa-solid fa-magnifying-glass text-secondary"></i>
                                </span>
                                <input type="text" name="search" class="form-control border-start-0 <?= $search !== '' ? 'border-end-0' : '' ?> ps-0"
                                       placeholder="Search username or patient portal no."
                                       value="<?= htmlspecialchars($search) ?>">
                                <?php if ($search !== ''): ?>
                                <a href="?date_from=<?= urlencode($dateFrom) ?>&date_to=<?= urlencode($dateTo) ?>"
                                   class="input-group-text bg-white border-start-0" title="Clear search">
                                    <i class="fa-solid fa-xmark text-secondary"></i>
                                </a>
                                <?php endif; ?>
                            </div>
                        </div>
                        <div class="col-6 col-md-3">
                            <div class="input-group">
                                <span class="input-group-text bg-white border-end-0">
                                    <i class="fa-solid fa-calendar-day text-secondary"></i>
                                </span>
                                <input type="date" name="date_from" class="form-control border-start-0 ps-0"
                                       value="<?= htmlspecialchars($dateFrom) ?>" title="From date">
                            </div>
                        </div>
                        <div class="col-6 col-md-3">
                            <div class="input-group">
                                <span class="input-group-text bg-white border-end-0">
                                    <i class="fa-solid fa-calendar-day text-secondary"></i>
                                </span>
                                <input type="date" name="date_to" class="form-control border-start-0 ps-0"
                                       value="<?= htmlspecialchars($dateTo) ?>" title="To date">
                            </div>
                        </div>
                        <div class="col-auto d-flex gap-2">
                            <button type="submit" class="btn btn-primary rounded-3" title="Apply filters">
                                <i class="fa-solid fa-magnifying-glass"></i>
                            </button>
                            <?php if (!$isTodayView): ?>
                            <a href="?" class="btn btn-outline-secondary rounded-3" title="Back to today">
                                <i class="fa-solid fa-calendar-day me-1"></i>Today
                            </a>
                            <?php endif; ?>
                        </div>
                    </form>
                </div>
            </div>

            <!-- ── Table ────────────────────────────────────────────────── -->
            <div class="card border-0 shadow-sm rounded-3 overflow-hidden">
                <div class="table-responsive">
                    <table class="table align-middle mb-0 custom-staff-table">
                        <thead>
                            <tr>
                                <th scope="col" class="text-secondary fw-semibold py-3 px-4">Patient Username</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">Patient Portal No.</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">Login Time</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">Logout Time</th>
                                <th scope="col" class="text-secondary fw-semibold py-3 text-center">Duration</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if (empty($logs)): ?>
                                <tr>
                                    <td colspan="5" class="p-0">
                                        <div class="d-flex flex-column justify-content-center align-items-center text-muted" style="height: 180px;">
                                            <i class="fa-solid fa-rectangle-list fa-2x mb-2"></i>
                                            No patient activity records found<?= $isTodayView ? ' for today' : '' ?>.
                                        </div>
                                    </td>
                                </tr>
                            <?php else: ?>
                                <?php foreach ($logs as $log): ?>
                                    <tr>
                                        <td class="fw-medium text-dark px-4">
                                            <i class="fa-solid fa-user me-2 text-secondary"></i><?= htmlspecialchars($log['username']) ?>
                                        </td>
                                        <td class="text-center">
                                            <?php if (!empty($log['patient_no'])): ?>
                                                <span class="badge bg-info-subtle text-info border border-info-subtle">
                                                    <?= htmlspecialchars($log['patient_no']) ?>
                                                </span>
                                            <?php else: ?>
                                                <span class="text-muted">—</span>
                                            <?php endif; ?>
                                        </td>
                                        <td class="text-center"><?= htmlspecialchars($log['login_at']) ?></td>
                                        <td class="text-center">
                                            <?php if ($log['logout_at']): ?>
                                                <?= htmlspecialchars($log['logout_at']) ?>
                                            <?php else: ?>
                                                <span class="badge bg-warning-subtle text-warning border border-warning-subtle">
                                                    <i class="fa-solid fa-circle fa-2xs me-1"></i>Active / not logged out
                                                </span>
                                            <?php endif; ?>
                                        </td>
                                        <td class="text-center">
                                            <?php if ($log['logout_at']): ?>
                                                <?php
                                                    $diff = strtotime($log['logout_at']) - strtotime($log['login_at']);
                                                    echo htmlspecialchars(gmdate('H:i:s', max(0, $diff)));
                                                ?>
                                            <?php else: ?>
                                                <span class="text-muted">—</span>
                                            <?php endif; ?>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>

            <p class="text-muted small mt-3 mb-0">
                <i class="fa-solid fa-circle-info me-1"></i>
                Showing the most recent 200 patient sessions<?= $hasActiveFilters ? ' matching your filters' : '' ?>.
                Rows marked "Active / not logged out" mean the session ended without an explicit logout (e.g. browser closed or session expired).
            </p>

        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>