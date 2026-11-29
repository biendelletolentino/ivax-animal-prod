<?php
// admin/admin_dashboard.php — Analytics dashboard
//   SuperAdmin (user_id === 'S-ADMIN-2022-2026-1011') → sees every branch (aggregate, or
//   filtered to one branch via ?branch=)
//   Admin                                              → sees only their own assigned branch
//
// Filters:
//   ?branch=   SuperAdmin-only branch filter (unchanged behaviour)
//   ?range=    today | 7d | 30d | 3m | custom   (default 30d)
//   ?start= / ?end=  used only when range=custom (Y-m-d)
// Every chart below respects both filters.
//
// Charts (Chart.js):
//   - Patients per branch                 (SuperAdmin / All Branches view only)
//   - Patient Registration Trend          (NEW — new patient records per day)
//   - Vaccination Trend                   (NEW — doses administered per day)
//   - Patients In Scope (Records vs Transferred In)
//   - Record Status breakdown             (Ongoing / Completed / Incomplete) + numeric list
//   - Exposure Category breakdown         (I / II / III / Booster)
//   - Exposure Category Trend             (NEW — category mix over time)
//   - ARV Stock by brand
//   - ARV Usage Trend                     (NEW — doses used vs. estimated remaining stock)
//   - Personnel (Admins vs Staff)
//
// Plus: KPI comparison cards (this period vs. previous period of equal length)
// and a Low-Stock Alert banner.
//
// Patient counts are derived from blind-index columns (branch_scope_idx /
// transferred_branch_idx / record_status_idx / exp_category_idx) so we never
// have to decrypt patient_record just to produce headcounts/breakdowns —
// same approach used in admin_monitor_branch.php. Admin/Staff branch columns
// and arv_stocks.branch_name have no blind index for range queries, so those
// (small) tables are decrypted in full where needed, same as before.
//
// NOTE on the ARV Usage Trend chart: arv_stocks only stores a live running
// quantity — history of restocks isn't logged — so "remaining stock" per past
// day is reconstructed by walking today's total backwards through the doses
// we know were administered in the selected range. That's exact if the only
// thing that changed stock during the range was dose administration; a manual
// restock/adjustment inside the range will shift the reconstructed line. It's
// intended as a usage-trend visual, not an audited historical balance.

require_once __DIR__ . '/../auth/guard.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/blind_index.php';
require_once __DIR__ . '/../config/scheduled_tasks.php';

guard_require_role('Admin');

// ── Resolve caller identity ───────────────────────────────────────────────────
const SUPER_ADMIN_ID = 'S-ADMIN-2022-2026-1011';
$is_super_admin = ($_SESSION['user_id'] === SUPER_ADMIN_ID);

// Below this quantity, an ARV brand at a branch is flagged as low stock.
const LOW_STOCK_THRESHOLD = 20;
// Earliest date allowed in the custom range picker.
const CUSTOM_RANGE_MIN_DATE = '2000-01-01';

$db = getDBConnection();
runScheduledTasksIfDue($db);

// ── Resolve caller branch (same pattern as admin_monitor_branch.php) ─────────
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

// ── Branch list (kept identical to admin_monitor_branch.php) ─────────────────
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

// ── Determine viewing scope ───────────────────────────────────────────────────
// Admin: always locked to their own branch. SuperAdmin: optional ?branch=
// filter — empty means "All Branches" (system-wide aggregate).
$view_branch = $is_super_admin ? trim($_GET['branch'] ?? '') : $caller_branch;
if ($view_branch !== '' && !in_array($view_branch, $all_branches, true)) {
    $view_branch = ''; // unknown branch — fall back to All Branches (SuperAdmin only)
}
$view_all    = $is_super_admin && $view_branch === '';
$scope_label = $view_all ? 'All Branches' : $view_branch;

// Branch-scope blind indexes, usable across every date-scoped query below.
$view_reg_idx   = $view_all ? null : BlindIndex::of($view_branch, 'branch_scope');
$view_trans_idx = $view_all ? null : BlindIndex::of($view_branch, 'transferred_branch');

// Strict Y-m-d parser: rejects wrong formats, 5+ digit years, and overflow dates (e.g. 2026-02-31).
function parseStrictDate(string $s): ?DateTime {
    $d   = DateTime::createFromFormat('!Y-m-d', $s);
    $err = DateTime::getLastErrors();
    if (!$d || ($err && ($err['warning_count'] > 0 || $err['error_count'] > 0))) return null;
    return $d->format('Y-m-d') === $s ? $d : null;
}

// Returns an error message, or null when the custom range is valid.
function validateCustomRange(string $start, string $end): ?string {
    $min   = new DateTime(CUSTOM_RANGE_MIN_DATE);
    $today = new DateTime('today');

    if ($start === '' || $end === '') {
        return 'Please enter both a start date and an end date.';
    }

    foreach (['Start' => $start, 'End' => $end] as $name => $value) {
        $d = parseStrictDate($value);
        if ($d === null) {
            return "{$name} date is not a valid date.";
        }
        if ($d < $min) {
            return "{$name} date cannot be earlier than " . $min->format('M j, Y') . '. Please check the year.';
        }
        if ($d > $today) {
            return "{$name} date cannot be in the future.";
        }
        if (parseStrictDate($start) > parseStrictDate($end)) {
            return 'Start date must be on or before the end date.';
        }
    }
    return null;
}

// ══════════════════════════════════════════════════════════════════════════════
// Date range filter — Today / 7 days / 30 days / 3 months / custom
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

// Invalid custom range → fall back to the default 30-day view and tell the user why.
$range_error = '';
if ($range_param === 'custom') {
    $range_error = validateCustomRange($custom_start, $custom_end) ?? '';
    if ($range_error !== '') {
        $range_param  = '30d';
        $custom_start = '';
        $custom_end   = '';
    }
}

$custom_min = CUSTOM_RANGE_MIN_DATE;
$custom_max = (new DateTime('today'))->format('Y-m-d');

[$range_start, $range_end, $prev_start, $prev_end, $range_label, $range_param, $range_span_days] =
    resolveDateRange($range_param, $custom_start, $custom_end);

// String forms for binding: DATETIME columns (created_at) vs DATE columns (dose_date).
$range_start_dt = $range_start->format('Y-m-d H:i:s');
$range_end_dt   = $range_end->format('Y-m-d H:i:s');
$prev_start_dt  = $prev_start->format('Y-m-d H:i:s');
$prev_end_dt    = $prev_end->format('Y-m-d H:i:s');

$range_start_d = $range_start->format('Y-m-d');
$range_end_d   = $range_end->format('Y-m-d');
$prev_start_d  = $prev_start->format('Y-m-d');
$prev_end_d    = $prev_end->format('Y-m-d');

// Build a helper for preserving filters across links (branch <-> range).
function buildFilterUrl(array $overrides, string $view_branch, bool $is_super_admin, string $range_param, string $custom_start, string $custom_end): string {
    $params = [];
    if ($is_super_admin && $view_branch !== '') $params['branch'] = $view_branch;
    if ($range_param !== '30d') $params['range'] = $range_param;
    if ($range_param === 'custom') {
        if ($custom_start !== '') $params['start'] = $custom_start;
        if ($custom_end !== '')   $params['end']   = $custom_end;
    }
    $params = array_merge($params, $overrides);
    // Drop empty values so the URL stays clean.
    $params = array_filter($params, fn($v) => $v !== '' && $v !== null);
    return '?' . http_build_query($params);
}

// Ordered list of every day in [start, end] as 'Y-m-d' => 0, used to zero-fill
// chart series so days with no activity still render as a point on the line.
function zeroFilledDaySeries(DateTime $start, DateTime $end): array {
    $days = [];
    $cursor = (clone $start)->setTime(0, 0, 0);
    $last   = (clone $end)->setTime(0, 0, 0);
    while ($cursor <= $last) {
        $days[$cursor->format('Y-m-d')] = 0;
        $cursor->modify('+1 day');
    }
    return $days;
}

function pctChange(int $current, int $previous): ?float {
    if ($previous === 0) return $current > 0 ? null : 0.0; // null == "n/a" (no baseline)
    return round((($current - $previous) / $previous) * 100, 1);
}

// Builds plain-language interpretation bullets for a daily trend series.
// $series = ['Y-m-d' => count, ...] already zero-filled for the selected range.
function interpretTrend(
    array $series, int $prevTotal, ?float $pct,
    string $rangeLabel, int $spanDays, string $what, string $whatShort
): array {
    $e     = fn(string $s) => htmlspecialchars($s, ENT_QUOTES);
    $total = (int) array_sum($series);
    $notes = [];

    // Nothing recorded at all
    if ($total === 0) {
        $notes[] = "No {$e($what)} were recorded during <strong>{$e($rangeLabel)}</strong>.";
        if ($prevTotal > 0) {
            $notes[] = "The previous {$spanDays} day(s) had <strong>" . number_format($prevTotal) . "</strong>, so activity has stopped or not yet started in this period.";
        }
        return $notes;
    }

    // Single-day range
    if ($spanDays === 1) {
        $notes[] = "<strong>" . number_format($total) . "</strong> {$e($what)} recorded for <strong>{$e($rangeLabel)}</strong>.";
    } else {
        $avg        = $total / $spanDays;
        $activeDays = count(array_filter($series, fn($v) => $v > 0));
        $quietDays  = $spanDays - $activeDays;
        $peakVal    = max($series);
        $peakDays   = array_keys($series, $peakVal);
        $peakFirst  = (new DateTime($peakDays[0]))->format('M j, Y');

        $notes[] = "During <strong>{$e($rangeLabel)}</strong>, <strong>" . number_format($total) . "</strong> {$e($what)} were recorded, averaging <strong>" . number_format($avg, 1) . "</strong> per day over {$spanDays} days.";

        $peakText = "Highest day: <strong>{$peakFirst}</strong> with <strong>" . number_format($peakVal) . "</strong> {$e($whatShort)}";
        if (count($peakDays) > 1) $peakText .= ' (tied with ' . (count($peakDays) - 1) . ' other day' . (count($peakDays) > 2 ? 's' : '') . ')';
        $notes[] = $peakText . '.';

        $notes[] = "Activity occurred on <strong>{$activeDays}</strong> of {$spanDays} days" .
                   ($quietDays > 0 ? "; <strong>{$quietDays}</strong> day(s) had none." : '; every day had activity.');

        // Momentum: second half vs first half of the range
        if ($spanDays >= 4) {
            $vals   = array_values($series);
            $half   = intdiv($spanDays, 2);
            $first  = array_sum(array_slice($vals, 0, $half));
            $second = array_sum(array_slice($vals, $spanDays - $half));
            if ($second > $first)      $notes[] = "Momentum: activity <strong class=\"text-success\">picked up</strong> in the later part of the range ({$second} vs. {$first} in the earlier part).";
            elseif ($second < $first)  $notes[] = "Momentum: activity <strong class=\"text-danger\">slowed down</strong> in the later part of the range ({$second} vs. {$first} in the earlier part).";
            else                       $notes[] = "Momentum: activity was <strong>steady</strong> across the range.";
        }
    }

    // Comparison against the previous period of equal length
    if ($pct === null) {
        $notes[] = "The previous {$spanDays} day(s) had none, so there is no baseline for a percentage comparison.";
    } elseif ($pct > 0) {
        $notes[] = "<strong class=\"text-success\">Up " . number_format($pct, 1) . "%</strong> compared with the previous {$spanDays} day(s) (" . number_format($prevTotal) . ").";
    } elseif ($pct < 0) {
        $notes[] = "<strong class=\"text-danger\">Down " . number_format(abs($pct), 1) . "%</strong> compared with the previous {$spanDays} day(s) (" . number_format($prevTotal) . ").";
    } else {
        $notes[] = "<strong>No change</strong> compared with the previous {$spanDays} day(s) (" . number_format($prevTotal) . ").";
    }

    return $notes;
}

// ── Known enumerations + their blind indexes (computed once) ─────────────────
$statuses   = ['Ongoing', 'Completed', 'Incomplete'];
$categories = ['I', 'II', 'III', 'Booster'];

$status_idx = [];
foreach ($statuses as $s) $status_idx[$s] = BlindIndex::of($s, 'record_status');

$category_idx = [];
foreach ($categories as $c) $category_idx[$c] = BlindIndex::of($c, 'exp_category');

$status_colors   = ['Ongoing' => '#ffc107', 'Completed' => '#198754', 'Incomplete' => '#dc3545'];
$category_colors = ['I' => '#adb5bd', 'II' => '#0dcaf0', 'III' => '#dc3545', 'Booster' => '#9b59b6'];
$brand_colors     = ['Verorab' => '#0d6efd', 'Abhayrab' => '#6610f2', 'RabAvert' => '#20c997', 'ChiroRab' => '#fd7e14', 'VaxiRab N' => '#d63384'];
$all_arv_brands   = ['Verorab', 'Abhayrab', 'RabAvert', 'ChiroRab', 'VaxiRab N'];

// ── Patient counts (all-time, unchanged from before) ─────────────────────────
$patients_by_branch = [];                       // All Branches view only: branch => total in scope
$status_counts      = array_fill_keys($statuses, 0);
$category_counts    = array_fill_keys($categories, 0);
$total_records      = 0;
$total_transferred   = 0;

try {
    if ($view_all) {
        // Records + transferred, grouped per branch via blind index (no decryption)
        $records_counts = [];
        $stmt = $db->prepare(
            "SELECT branch_scope_idx, COUNT(DISTINCT patient_no) AS cnt
             FROM   patient_record
             WHERE  created_at BETWEEN ? AND ?
             GROUP BY branch_scope_idx"
        );
        $stmt->bind_param('ss', $range_start_dt, $range_end_dt);
        $stmt->execute();
        $res = $stmt->get_result();
        while ($row = $res->fetch_assoc()) {
            $records_counts[$row['branch_scope_idx']] = (int) $row['cnt'];
        }
        $stmt->close();

        $transferred_counts = [];
        $stmt = $db->prepare(
            "SELECT transferred_branch_idx, COUNT(DISTINCT patient_no) AS cnt
             FROM   patient_record
             WHERE  transferred_branch_idx IS NOT NULL
               AND  created_at BETWEEN ? AND ?
             GROUP BY transferred_branch_idx"
        );
        $stmt->bind_param('ss', $range_start_dt, $range_end_dt);
        $stmt->execute();
        $res = $stmt->get_result();
        while ($row = $res->fetch_assoc()) {
            $transferred_counts[$row['transferred_branch_idx']] = (int) $row['cnt'];
        }
        $stmt->close();

        foreach ($all_branches as $b) {
            $regIdx   = BlindIndex::of($b, 'branch_scope');
            $transIdx = BlindIndex::of($b, 'transferred_branch');
            $rec = $records_counts[$regIdx]       ?? 0;
            $tr  = $transferred_counts[$transIdx] ?? 0;

            $patients_by_branch[$b] = $rec + $tr;
            $total_records          += $rec;
            $total_transferred      += $tr;
        }

        // System-wide status / category breakdown (date-filtered)
        $stmt = $db->prepare(
            "SELECT record_status_idx, COUNT(*) AS cnt FROM patient_record
             WHERE created_at BETWEEN ? AND ?
             GROUP BY record_status_idx"
        );
        $stmt->bind_param('ss', $range_start_dt, $range_end_dt);
        $stmt->execute();
        $res = $stmt->get_result();
        $raw_status = [];
        while ($row = $res->fetch_assoc()) $raw_status[$row['record_status_idx']] = (int) $row['cnt'];
        $stmt->close();
        foreach ($statuses as $s) $status_counts[$s] = $raw_status[$status_idx[$s]] ?? 0;

        $stmt = $db->prepare(
            "SELECT exp_category_idx, COUNT(*) AS cnt FROM patient_record
             WHERE created_at BETWEEN ? AND ?
             GROUP BY exp_category_idx"
        );
        $stmt->bind_param('ss', $range_start_dt, $range_end_dt);
        $stmt->execute();
        $res = $stmt->get_result();
        $raw_cat = [];
        while ($row = $res->fetch_assoc()) $raw_cat[$row['exp_category_idx']] = (int) $row['cnt'];
        $stmt->close();
        foreach ($categories as $c) $category_counts[$c] = $raw_cat[$category_idx[$c]] ?? 0;

    } else {
        $regIdx   = $view_reg_idx;
        $transIdx = $view_trans_idx;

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
    }
} catch (Exception $e) {
    error_log('admin_dashboard — patient count error: ' . $e->getMessage());
}

// $total_patients_scope = $total_records + $total_transferred;
$total_patients_scope = 0;
try {
    if ($view_all) {
        $res = $db->query("SELECT COUNT(DISTINCT patient_id) AS cnt FROM patient");
        $total_patients_scope = (int) ($res ? ($res->fetch_assoc()['cnt'] ?? 0) : 0);
    } else {
        $stmt = $db->prepare(
            "SELECT COUNT(DISTINCT p.patient_id) AS cnt
             FROM   patient p
             JOIN   patient_record pr ON pr.patient_no = p.linked_record_no
             WHERE  pr.branch_scope_idx = ? OR pr.transferred_branch_idx = ?"
        );
        $stmt->bind_param('ss', $view_reg_idx, $view_trans_idx);
        $stmt->execute();
        $total_patients_scope = (int) ($stmt->get_result()->fetch_assoc()['cnt'] ?? 0);
        $stmt->close();
    }
} catch (Exception $e) {
    error_log('admin_dashboard — total patients (patient_id) error: ' . $e->getMessage());
}


$status_total_scope   = array_sum($status_counts); // for numbers + percentages list

// ── Records Open KPI: all-time, NOT affected by the date range ──────────────
$open_records_all   = 0;
$records_total_all  = 0;

try {
    $ongoingIdx = $status_idx['Ongoing'];

    if ($view_all) {
        $stmt = $db->prepare("SELECT COUNT(*) AS cnt FROM patient_record WHERE record_status_idx = ?");
        $stmt->bind_param('s', $ongoingIdx);
        $stmt->execute();
        $open_records_all = (int) ($stmt->get_result()->fetch_assoc()['cnt'] ?? 0);
        $stmt->close();

        $res = $db->query("SELECT COUNT(*) AS cnt FROM patient_record");
        $records_total_all = (int) ($res ? ($res->fetch_assoc()['cnt'] ?? 0) : 0);
    } else {
        $stmt = $db->prepare(
            "SELECT COUNT(*) AS cnt FROM patient_record
             WHERE record_status_idx = ? AND (branch_scope_idx = ? OR transferred_branch_idx = ?)"
        );
        $stmt->bind_param('sss', $ongoingIdx, $view_reg_idx, $view_trans_idx);
        $stmt->execute();
        $open_records_all = (int) ($stmt->get_result()->fetch_assoc()['cnt'] ?? 0);
        $stmt->close();

        $stmt = $db->prepare(
            "SELECT COUNT(*) AS cnt FROM patient_record
             WHERE branch_scope_idx = ? OR transferred_branch_idx = ?"
        );
        $stmt->bind_param('ss', $view_reg_idx, $view_trans_idx);
        $stmt->execute();
        $records_total_all = (int) ($stmt->get_result()->fetch_assoc()['cnt'] ?? 0);
        $stmt->close();
    }
} catch (Exception $e) {
    error_log('admin_dashboard — records open (all-time) error: ' . $e->getMessage());
}

// ══════════════════════════════════════════════════════════════════════════════
// NEW: Patient Registration Trend — new patient_record rows per day, in range,
// plus the same-length previous period total for the KPI delta card.
// ══════════════════════════════════════════════════════════════════════════════
$registration_series = zeroFilledDaySeries($range_start, $range_end);
$registrations_current_total  = 0;
$registrations_previous_total = 0;

try {
    if ($view_all) {
        $stmt = $db->prepare(
            "SELECT DATE(created_at) AS d, COUNT(*) AS cnt
             FROM   patient_record
             WHERE  created_at BETWEEN ? AND ?
             GROUP BY DATE(created_at)"
        );
        $stmt->bind_param('ss', $range_start_dt, $range_end_dt);
    } else {
        $stmt = $db->prepare(
            "SELECT DATE(created_at) AS d, COUNT(*) AS cnt
             FROM   patient_record
             WHERE  created_at BETWEEN ? AND ?
               AND  (branch_scope_idx = ? OR transferred_branch_idx = ?)
             GROUP BY DATE(created_at)"
        );
        $stmt->bind_param('ssss', $range_start_dt, $range_end_dt, $view_reg_idx, $view_trans_idx);
    }
    $stmt->execute();
    $res = $stmt->get_result();
    while ($row = $res->fetch_assoc()) {
        if (isset($registration_series[$row['d']])) $registration_series[$row['d']] = (int) $row['cnt'];
        $registrations_current_total += (int) $row['cnt'];
    }
    $stmt->close();

    if ($view_all) {
        $stmt = $db->prepare("SELECT COUNT(*) AS cnt FROM patient_record WHERE created_at BETWEEN ? AND ?");
        $stmt->bind_param('ss', $prev_start_dt, $prev_end_dt);
    } else {
        $stmt = $db->prepare(
            "SELECT COUNT(*) AS cnt FROM patient_record
             WHERE created_at BETWEEN ? AND ? AND (branch_scope_idx = ? OR transferred_branch_idx = ?)"
        );
        $stmt->bind_param('ssss', $prev_start_dt, $prev_end_dt, $view_reg_idx, $view_trans_idx);
    }
    $stmt->execute();
    $registrations_previous_total = (int) ($stmt->get_result()->fetch_assoc()['cnt'] ?? 0);
    $stmt->close();
} catch (Exception $e) {
    error_log('admin_dashboard — registration trend error: ' . $e->getMessage());
}
$registrations_pct_change = pctChange($registrations_current_total, $registrations_previous_total);

// ══════════════════════════════════════════════════════════════════════════════
// NEW: Vaccination Trend — doses administered per day, in range (qty summed),
// scoped by the patient record's branch (dose_site itself isn't blind-indexed).
// ══════════════════════════════════════════════════════════════════════════════
$vaccination_series = zeroFilledDaySeries($range_start, $range_end);
$doses_current_total  = 0;
$doses_previous_total = 0;

try {
    if ($view_all) {
        $stmt = $db->prepare(
            "SELECT vd.dose_date AS d, SUM(vd.dose_qty) AS cnt
             FROM   vaccination_doses vd
             WHERE  vd.dose_date BETWEEN ? AND ? AND vd.dose_date IS NOT NULL
             GROUP BY vd.dose_date"
        );
        $stmt->bind_param('ss', $range_start_d, $range_end_d);
    } else {
        $stmt = $db->prepare(
            "SELECT vd.dose_date AS d, SUM(vd.dose_qty) AS cnt
             FROM   vaccination_doses vd
             JOIN   patient_record pr ON pr.id = vd.record_id
             WHERE  vd.dose_date BETWEEN ? AND ? AND vd.dose_date IS NOT NULL
               AND  (pr.branch_scope_idx = ? OR pr.transferred_branch_idx = ?)
             GROUP BY vd.dose_date"
        );
        $stmt->bind_param('ssss', $range_start_d, $range_end_d, $view_reg_idx, $view_trans_idx);
    }
    $stmt->execute();
    $res = $stmt->get_result();
    while ($row = $res->fetch_assoc()) {
        $cnt = (int) $row['cnt'];
        if (isset($vaccination_series[$row['d']])) $vaccination_series[$row['d']] = $cnt;
        $doses_current_total += $cnt;
    }
    $stmt->close();

    if ($view_all) {
        $stmt = $db->prepare(
            "SELECT COALESCE(SUM(dose_qty),0) AS cnt FROM vaccination_doses
             WHERE dose_date BETWEEN ? AND ? AND dose_date IS NOT NULL"
        );
        $stmt->bind_param('ss', $prev_start_d, $prev_end_d);
    } else {
        $stmt = $db->prepare(
            "SELECT COALESCE(SUM(vd.dose_qty),0) AS cnt
             FROM   vaccination_doses vd
             JOIN   patient_record pr ON pr.id = vd.record_id
             WHERE  vd.dose_date BETWEEN ? AND ? AND vd.dose_date IS NOT NULL
               AND  (pr.branch_scope_idx = ? OR pr.transferred_branch_idx = ?)"
        );
        $stmt->bind_param('ssss', $prev_start_d, $prev_end_d, $view_reg_idx, $view_trans_idx);
    }
    $stmt->execute();
    $doses_previous_total = (int) ($stmt->get_result()->fetch_assoc()['cnt'] ?? 0);
    $stmt->close();
} catch (Exception $e) {
    error_log('admin_dashboard — vaccination trend error: ' . $e->getMessage());
}
$doses_pct_change = pctChange($doses_current_total, $doses_previous_total);

// ══════════════════════════════════════════════════════════════════════════════
// NEW: Exposure Category Trend — per-category daily counts, in range.
// ══════════════════════════════════════════════════════════════════════════════
$category_series = [];
foreach ($categories as $c) $category_series[$c] = zeroFilledDaySeries($range_start, $range_end);

try {
    foreach ($categories as $c) {
        $cIdx = $category_idx[$c];
        if ($view_all) {
            $stmt = $db->prepare(
                "SELECT DATE(created_at) AS d, COUNT(*) AS cnt
                 FROM   patient_record
                 WHERE  exp_category_idx = ? AND created_at BETWEEN ? AND ?
                 GROUP BY DATE(created_at)"
            );
            $stmt->bind_param('sss', $cIdx, $range_start_dt, $range_end_dt);
        } else {
            $stmt = $db->prepare(
                "SELECT DATE(created_at) AS d, COUNT(*) AS cnt
                 FROM   patient_record
                 WHERE  exp_category_idx = ? AND created_at BETWEEN ? AND ?
                   AND  (branch_scope_idx = ? OR transferred_branch_idx = ?)
                 GROUP BY DATE(created_at)"
            );
            $stmt->bind_param('sssss', $cIdx, $range_start_dt, $range_end_dt, $view_reg_idx, $view_trans_idx);
        }
        $stmt->execute();
        $res = $stmt->get_result();
        while ($row = $res->fetch_assoc()) {
            if (isset($category_series[$c][$row['d']])) $category_series[$c][$row['d']] = (int) $row['cnt'];
        }
        $stmt->close();
    }
} catch (Exception $e) {
    error_log('admin_dashboard — category trend error: ' . $e->getMessage());
}

// ── Admin / Staff counts — branch column has no blind index, so these two ───
// (small) tables are decrypted in full and grouped in PHP, same as
// admin_monitor_branch.php.
$admin_counts = array_fill_keys($all_branches, 0);
$staff_counts = array_fill_keys($all_branches, 0);

try {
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
    error_log('admin_dashboard — admin count error: ' . $e->getMessage());
}

try {
    $res = $db->query("SELECT branch FROM staff");
    while ($res && $row = $res->fetch_assoc()) {
        $b = Encryption::decrypt($row['branch']) ?? '';
        if ($b !== '' && isset($staff_counts[$b])) $staff_counts[$b]++;
    }
} catch (Exception $e) {
    error_log('admin_dashboard — staff count error: ' . $e->getMessage());
}

$total_admins_scope = $view_all ? array_sum($admin_counts) : ($admin_counts[$view_branch] ?? 0);
$total_staff_scope  = $view_all ? array_sum($staff_counts) : ($staff_counts[$view_branch] ?? 0);

// ── ARV Stock ──────────────────────────────────────────────────────────────────
$stock_by_brand_scope = array_fill_keys($all_arv_brands, 0);
$stock_total_scope    = 0;
$stock_matrix         = []; // branch => brand => qty, within current scope (for low-stock alerts)

try {
    $res = $db->query("SELECT branch_name, brand_name, quantity FROM arv_stocks");
    while ($res && $row = $res->fetch_assoc()) {
        $b = Encryption::decrypt($row['branch_name']) ?? '';
        if ($b === '' || !in_array($row['brand_name'], $all_arv_brands, true)) continue;
        if (!$view_all && $b !== $view_branch) continue;

        $qty = (int) $row['quantity'];
        $stock_by_brand_scope[$row['brand_name']] += $qty;
        $stock_total_scope += $qty;

        $stock_matrix[$b] ??= array_fill_keys($all_arv_brands, 0);
        $stock_matrix[$b][$row['brand_name']] += $qty;
    }
} catch (Exception $e) {
    error_log('admin_dashboard — stock fetch error: ' . $e->getMessage());
}

// ── NEW: Low-stock alerts, within current branch scope ────────────────────────
$low_stock_alerts = [];
foreach ($stock_matrix as $b => $brands) {
    foreach ($brands as $brand => $qty) {
        if ($qty < LOW_STOCK_THRESHOLD) {
            $low_stock_alerts[] = ['branch' => $b, 'brand' => $brand, 'qty' => $qty];
        }
    }
}
usort($low_stock_alerts, fn($a, $b) => $a['qty'] <=> $b['qty']);

// ══════════════════════════════════════════════════════════════════════════════
// NEW: ARV Usage Trend — doses used per day (range) vs. a reconstructed
// "remaining stock" line. See the note at the top of the file re: accuracy.
// ══════════════════════════════════════════════════════════════════════════════
$usage_series     = $vaccination_series; // doses used per day — same underlying data as the vaccination trend
$usage_total_in_range = array_sum($usage_series);
$stock_at_range_start = $stock_total_scope + $usage_total_in_range;

$remaining_series = [];
$running = $stock_at_range_start;
foreach ($usage_series as $day => $used) {
    $running -= $used;
    $remaining_series[$day] = max(0, $running);
}

// ══════════════════════════════════════════════════════════════════════════════
// Scheduled Patients Today — patients whose next pending dose is due today.
// Mirrors the logic in cron/send_vaccination_reminders.php (always "today",
// independent of the date-range filter, but respects the branch scope).
// ══════════════════════════════════════════════════════════════════════════════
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
    $ongoingIdx = $status_idx['Ongoing'];

    $sql = "
        SELECT pr.id, pr.patient_no, pr.patient_name, pr.contact, pr.exp_category,
               pr.date_exposure, pr.initial_branch, pr.transferred_branch
        FROM   patient_record pr
        INNER JOIN (
            SELECT patient_name_idx, MAX(created_at) AS latest_at
            FROM   patient_record
            GROUP BY patient_name_idx
        ) latest ON pr.patient_name_idx = latest.patient_name_idx
                AND pr.created_at      = latest.latest_at
        WHERE  pr.record_status_idx = ?
    ";
    if ($view_all) {
        $stmt = $db->prepare($sql);
        $stmt->bind_param('s', $ongoingIdx);
    } else {
        $sql .= " AND (pr.branch_scope_idx = ? OR pr.transferred_branch_idx = ?)";
        $stmt = $db->prepare($sql);
        $stmt->bind_param('sss', $ongoingIdx, $view_reg_idx, $view_trans_idx);
    }
    $stmt->execute();
    $sched_rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $stmt->close();

    $doseStmt = $db->prepare("SELECT dose_label, dose_date FROM vaccination_doses WHERE record_id = ?");

    foreach ($sched_rows as $row) {
        $category = Encryption::decrypt($row['exp_category']) ?? '';
        $schedule = dashboardDoseSchedule($category);
        if (empty($schedule)) continue;

        $dateExp  = $row['date_exposure'] ? (Encryption::decrypt($row['date_exposure']) ?? '') : '';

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

        // Only the NEXT pending dose counts (same as the reminder cron).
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
                    'branch'      => Encryption::decrypt($row['initial_branch']) ?? '',
                    'transferred' => $row['transferred_branch'] ? (Encryption::decrypt($row['transferred_branch']) ?? '') : '',
                ];
            }
            break;
        }
    }
    $doseStmt->close();

    usort($scheduled_today, fn($a, $b) => strcasecmp($a['name'], $b['name']));
} catch (Exception $e) {
    error_log('admin_dashboard — scheduled today error: ' . $e->getMessage());
}

// ── Sort patients-by-branch (desc) for the All Branches bar chart ────────────
arsort($patients_by_branch);

$registration_notes = interpretTrend(
    $registration_series, $registrations_previous_total, $registrations_pct_change,
    $range_label, $range_span_days, 'new patient records', 'record(s)'
);
$vaccination_notes = interpretTrend(
    $vaccination_series, $doses_previous_total, $doses_pct_change,
    $range_label, $range_span_days, 'doses', 'dose(s)'
);

// ── JSON payloads for Chart.js (safe for inline <script> embedding) ─────────
$json_flags = JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP;

// Shared day labels (short, human-readable) for every trend chart.
$label_fmt     = $range_span_days > 180 ? "M j, 'y" : 'M j';
$trend_labels  = array_map(fn($d) => (new DateTime($d))->format($label_fmt), array_keys($registration_series));

$chart_patients_by_branch = [
    'labels' => array_keys($patients_by_branch),
    'data'   => array_values($patients_by_branch),
];
$chart_records_vs_transferred = [
    'labels' => ['Records at Branch', 'Transferred In'],
    'data'   => [$total_records, $total_transferred],
];
$chart_status = [
    'labels'  => array_keys($status_counts),
    'data'    => array_values($status_counts),
    'colors'  => array_values($status_colors),
];
$chart_category = [
    'labels'  => array_keys($category_counts),
    'data'    => array_values($category_counts),
    'colors'  => array_values($category_colors),
];
$chart_stock = [
    'labels'  => array_keys($stock_by_brand_scope),
    'data'    => array_values($stock_by_brand_scope),
    'colors'  => array_values($brand_colors),
];
$chart_personnel = [
    'labels' => ['Admins', 'Staff'],
    'data'   => [$total_admins_scope, $total_staff_scope],
];
$chart_registration_trend = [
    'labels' => $trend_labels,
    'data'   => array_values($registration_series),
];
$chart_vaccination_trend = [
    'labels' => $trend_labels,
    'data'   => array_values($vaccination_series),
];
$chart_category_trend = [
    'labels'   => $trend_labels,
    'datasets' => array_map(fn($c) => [
        'label' => $c,
        'data'  => array_values($category_series[$c]),
        'color' => $category_colors[$c],
    ], $categories),
];
$chart_usage_trend = [
    'labels'    => $trend_labels,
    'used'      => array_values($usage_series),
    'remaining' => array_values($remaining_series),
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
    <link rel="stylesheet" href="admin.css">
    <link rel="stylesheet" href="../mobile-optimizations.css">
</head>
<body>

    <?php include 'admin-sidebar.php'; ?>

    <div class="main-wrapper">
        <?php include 'admin-header.php'; ?>

        <div class="container-fluid px-4 py-3 overflow-y-auto" style="height: calc(100vh - 60px);">

            <!-- ── Role banner ────────────────────────────────────────────── -->
            <?php if (!$is_super_admin): ?>
                <div class="alert alert-info border-0 rounded-3 py-2 px-3 mb-3 small d-flex align-items-center gap-2">
                    <i class="fa-solid fa-circle-info text-info"></i>
                    <span>Showing analytics for <strong><?= htmlspecialchars($caller_branch) ?></strong> only.</span>
                </div>
            <?php endif; ?>

            <!-- ── Low-stock alert banner ─────────────────────────────────── -->
            <?php if (!empty($low_stock_alerts)): ?>
                <div class="alert alert-warning border-0 rounded-3 py-2 px-3 mb-3 small">
                    <div class="d-flex align-items-center gap-2 mb-1">
                        <i class="fa-solid fa-triangle-exclamation text-warning"></i>
                        <strong>Low ARV stock (below <?= LOW_STOCK_THRESHOLD ?> units):</strong>
                    </div>
                    <div class="d-flex flex-wrap gap-2">
                        <?php foreach ($low_stock_alerts as $alert): ?>
                            <span class="badge rounded-pill text-bg-warning fw-normal">
                                <?= htmlspecialchars($alert['brand']) ?><?= $view_all ? ' — ' . htmlspecialchars($alert['branch']) : '' ?>:
                                <strong><?= (int) $alert['qty'] ?></strong> left
                            </span>
                        <?php endforeach; ?>
                    </div>
                </div>
            <?php endif; ?>

            <div class="d-flex flex-column flex-md-row justify-content-between align-items-md-center gap-3 mb-3">
                <div>
                    <h4 class="fw-bold text-dark mb-1">
                        <i class="fa-solid fa-chart-pie me-2 text-primary"></i>Dashboard Analytics
                    </h4>
                    <p class="text-muted small mb-0">
                        Patients, ARV stock, and personnel overview — <strong><?= htmlspecialchars($scope_label) ?></strong>.
                        Trends below cover <strong><?= htmlspecialchars($range_label) ?></strong>.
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
                                $url = buildFilterUrl(['range' => $key === '30d' ? '' : $key, 'start' => '', 'end' => ''], $view_branch, $is_super_admin, $range_param, $custom_start, $custom_end);
                            ?>
                                <li><a class="dropdown-item rounded <?= $range_param === $key ? 'active' : '' ?>" href="<?= htmlspecialchars($url) ?>"><?= $lbl ?></a></li>
                            <?php endforeach; ?>
                            <li><hr class="dropdown-divider"></li>
                            <li class="px-2">
                            <form method="get" id="customRangeForm" class="d-flex flex-column gap-2" novalidate
                                data-min="<?= htmlspecialchars($custom_min) ?>" data-max="<?= htmlspecialchars($custom_max) ?>">
                                <?php if ($is_super_admin && $view_branch !== ''): ?>
                                    <input type="hidden" name="branch" value="<?= htmlspecialchars($view_branch) ?>">
                                <?php endif; ?>
                                <input type="hidden" name="range" value="custom">
                                <label class="small text-muted fw-semibold mb-0">Custom range</label>
                                <input type="date" name="start" class="form-control form-control-sm" required
                                    min="<?= htmlspecialchars($custom_min) ?>" max="<?= htmlspecialchars($custom_max) ?>"
                                    value="<?= htmlspecialchars($range_param === 'custom' ? $range_start_d : '') ?>">
                                <input type="date" name="end" class="form-control form-control-sm" required
                                    min="<?= htmlspecialchars($custom_min) ?>" max="<?= htmlspecialchars($custom_max) ?>"
                                    value="<?= htmlspecialchars($range_param === 'custom' ? $range_end_d : '') ?>">
                                <div id="customRangeError" class="text-danger small d-none"></div>
                                <button type="submit" class="btn btn-sm btn-primary">Apply</button>
                            </form>
                            </li>
                        </ul>
                    </div>

                    <!-- ── Branch filter (SuperAdmin only) ───────────────────── -->
                    <?php if ($is_super_admin): ?>
                    <div class="dropdown">
                        <button class="btn dropdown-toggle px-3 <?= !$view_all ? 'btn-primary' : 'btn-outline-secondary bg-white text-dark border-secondary-subtle' ?>"
                                type="button" data-bs-toggle="dropdown">
                            <?= !$view_all ? htmlspecialchars($view_branch) : 'All Branches' ?>
                        </button>
                        <ul class="dropdown-menu" style="max-height: 320px; overflow-y: auto;">
                            <?php if (!$view_all): ?>
                                <li><a class="dropdown-item text-danger fw-semibold" href="<?= htmlspecialchars(buildFilterUrl(['branch' => ''], '', $is_super_admin, $range_param, $custom_start, $custom_end)) ?>"><i class="fa-solid fa-xmark me-2"></i>Clear Filter (All Branches)</a></li>
                                <li><hr class="dropdown-divider"></li>
                            <?php endif; ?>
                            <li><span class="dropdown-item disabled text-muted fw-bold" style="font-size:.8rem; letter-spacing:.05em;">NCR</span></li>
                            <?php foreach ($ncr_branches as $b): ?>
                                <li><a class="dropdown-item <?= $view_branch === $b ? 'active' : '' ?>" href="<?= htmlspecialchars(buildFilterUrl(['branch' => $b], $b, $is_super_admin, $range_param, $custom_start, $custom_end)) ?>"><?= htmlspecialchars($b) ?></a></li>
                            <?php endforeach; ?>
                            <li><hr class="dropdown-divider my-1"></li>
                            <li><span class="dropdown-item disabled text-muted fw-bold" style="font-size:.8rem; letter-spacing:.05em;">CAVITE</span></li>
                            <?php foreach ($cavite_branches as $b): ?>
                                <li><a class="dropdown-item <?= $view_branch === $b ? 'active' : '' ?>" href="<?= htmlspecialchars(buildFilterUrl(['branch' => $b], $b, $is_super_admin, $range_param, $custom_start, $custom_end)) ?>"><?= htmlspecialchars($b) ?></a></li>
                            <?php endforeach; ?>
                        </ul>
                    </div>
                    <?php endif; ?>
                </div>
            </div>

            <?php if ($range_error !== ''): ?>
                <div class="alert alert-danger alert-dismissible fade show border-0 rounded-3 py-2 px-3 mb-3 small" role="alert">
                    <i class="fa-solid fa-circle-exclamation me-1"></i>
                    <?= htmlspecialchars($range_error) ?> Showing the last 30 days instead.
                    <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                </div>
            <?php endif; ?>

            <!-- ── Summary cards ──────────────────────────────────────────── -->
            <div class="row g-3 mb-2">
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Total Patients</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($total_patients_scope) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Admins</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($total_admins_scope) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Staff</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($total_staff_scope) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Total ARV Stock</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($stock_total_scope) ?></div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- ── KPI comparison cards (this period vs. previous period) ──── -->
            <div class="row g-3 mb-4">
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">New Patients <span class="text-lowercase">(<?= htmlspecialchars($range_label) ?>)</span></div>
                            <div class="d-flex align-items-baseline gap-2">
                                <div class="fs-4 fw-bold text-dark"><?= number_format($registrations_current_total) ?></div>
                                <?php if ($registrations_pct_change !== null): ?>
                                    <span class="small fw-semibold <?= $registrations_pct_change >= 0 ? 'text-success' : 'text-danger' ?>">
                                        <i class="fa-solid fa-arrow-<?= $registrations_pct_change >= 0 ? 'up' : 'down' ?>"></i>
                                        <?= number_format(abs($registrations_pct_change), 1) ?>%
                                    </span>
                                <?php else: ?>
                                    <span class="small text-muted">n/a</span>
                                <?php endif; ?>
                            </div>
                            <div class="text-muted" style="font-size:.72rem;">vs. previous <?= $range_span_days ?> day(s): <?= number_format($registrations_previous_total) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Doses Given <span class="text-lowercase">(<?= htmlspecialchars($range_label) ?>)</span></div>
                            <div class="d-flex align-items-baseline gap-2">
                                <div class="fs-4 fw-bold text-dark"><?= number_format($doses_current_total) ?></div>
                                <?php if ($doses_pct_change !== null): ?>
                                    <span class="small fw-semibold <?= $doses_pct_change >= 0 ? 'text-success' : 'text-danger' ?>">
                                        <i class="fa-solid fa-arrow-<?= $doses_pct_change >= 0 ? 'up' : 'down' ?>"></i>
                                        <?= number_format(abs($doses_pct_change), 1) ?>%
                                    </span>
                                <?php else: ?>
                                    <span class="small text-muted">n/a</span>
                                <?php endif; ?>
                            </div>
                            <div class="text-muted" style="font-size:.72rem;">vs. previous <?= $range_span_days ?> day(s): <?= number_format($doses_previous_total) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Low-Stock Brands</div>
                            <div class="fs-4 fw-bold <?= count($low_stock_alerts) > 0 ? 'text-danger' : 'text-dark' ?>"><?= count($low_stock_alerts) ?></div>
                            <div class="text-muted" style="font-size:.72rem;">below <?= LOW_STOCK_THRESHOLD ?> units in scope</div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Records Open</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($open_records_all) ?></div>
                            <div class="text-muted" style="font-size:.72rem;"><?= $records_total_all > 0 ? number_format(($open_records_all / $records_total_all) * 100, 1) : '0' ?>% of all records</div>
                        </div>
                    </div>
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
                                        <?php if ($view_all): ?><th class="small text-secondary">Branch</th><?php endif; ?>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($scheduled_today as $sp): ?>
                                    <tr>
                                        <td class="font-monospace small"><?= htmlspecialchars($sp['patient_no']) ?></td>
                                        <td class="fw-medium text-dark"><?= htmlspecialchars($sp['name']) ?></td>
                                        <td class="small text-secondary"><?= $sp['contact'] !== '' ? htmlspecialchars($sp['contact']) : '—' ?></td>
                                        <td>
                                            <span class="badge rounded-pill" style="background:<?= $category_colors[$sp['category']] ?? '#6c757d' ?>;">
                                                Cat. <?= htmlspecialchars($sp['category']) ?>
                                            </span>
                                        </td>
                                        <td><span class="badge text-bg-warning fw-semibold"><?= htmlspecialchars($sp['dose']) ?></span></td>
                                        <?php if ($view_all): ?>
                                        <td class="small text-secondary">
                                            <?= htmlspecialchars($sp['branch']) ?>
                                            <?php if ($sp['transferred'] !== ''): ?>
                                                <span class="text-muted">→ <?= htmlspecialchars($sp['transferred']) ?></span>
                                            <?php endif; ?>
                                        </td>
                                        <?php endif; ?>
                                    </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </div>
            </div>

            <!-- ── Charts ──────────────────────────────────────────────────── -->
            <div class="row g-3">

                <?php if ($view_all): ?>
                <!-- Patients per Branch — All Branches view only -->
                <div class="col-12">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-map-location-dot me-2 text-primary"></i>Patients In Scope by Branch</h6>
                            <div style="height:320px;"><canvas id="patientsByBranchChart"></canvas></div>
                        </div>
                    </div>
                </div>
                <?php endif; ?>

                <!-- NEW: Patient Registration Trend -->
                <div class="col-12 col-lg-6">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                           <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-arrow-trend-up me-2 text-primary"></i>Patient Registration Trend</h6>
                           <div style="height:280px;"><canvas id="registrationTrendChart"></canvas></div>
                            <div class="border-top mt-3 pt-3">
                                <div class="small fw-bold text-secondary text-uppercase mb-2"><i class="fa-regular fa-lightbulb me-1"></i>Interpretation</div>
                                <ul class="small text-dark mb-0 ps-3">
                                    <?php foreach ($registration_notes as $note): ?>
                                        <li class="mb-1"><?= $note ?></li>
                                    <?php endforeach; ?>
                                </ul>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- NEW: Vaccination Trend -->
                <div class="col-12 col-lg-6">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-syringe me-2 text-info"></i>Vaccination Trend (Doses Administered)</h6>
                            <div style="height:280px;"><canvas id="vaccinationTrendChart"></canvas></div>
                            <div class="border-top mt-3 pt-3">
                                <div class="small fw-bold text-secondary text-uppercase mb-2"><i class="fa-regular fa-lightbulb me-1"></i>Interpretation</div>
                                <ul class="small text-dark mb-0 ps-3">
                                    <?php foreach ($vaccination_notes as $note): ?>
                                        <li class="mb-1"><?= $note ?></li>
                                    <?php endforeach; ?>
                                </ul>
                            </div>
                        </div>
                    </div>
                </div>

                <div class="col-md-6 col-lg-4">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-users me-2 text-primary"></i>Records vs Transferred In</h6>
                            <div style="height:260px;"><canvas id="recordsVsTransferredChart"></canvas></div>
                        </div>
                    </div>
                </div>

                <!-- Record Status — donut + numbers/percentages list -->
                <div class="col-md-6 col-lg-4">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-clipboard-check me-2 text-success"></i>Record Status</h6>
                            <div style="height:200px;"><canvas id="statusChart"></canvas></div>
                            <ul class="list-unstyled mt-3 mb-0 small">
                                <?php foreach ($statuses as $s):
                                    $cnt = $status_counts[$s];
                                    $pct = $status_total_scope > 0 ? round(($cnt / $status_total_scope) * 100, 1) : 0;
                                ?>
                                <li class="d-flex align-items-center justify-content-between py-1">
                                    <span class="d-flex align-items-center gap-2">
                                        <span class="d-inline-block rounded-circle" style="width:10px;height:10px;background:<?= $status_colors[$s] ?>;"></span>
                                        <?= htmlspecialchars($s) ?>
                                    </span>
                                    <span class="fw-semibold text-dark"><?= number_format($cnt) ?> <span class="text-muted fw-normal">(<?= $pct ?>%)</span></span>
                                </li>
                                <?php endforeach; ?>
                            </ul>
                        </div>
                    </div>
                </div>

                <div class="col-md-6 col-lg-4">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-triangle-exclamation me-2 text-warning"></i>Exposure Category</h6>
                            <div style="height:260px;"><canvas id="categoryChart"></canvas></div>
                        </div>
                    </div>
                </div>

                <!-- NEW: Exposure Category Trend -->
                <div class="col-12">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-user-doctor me-2 text-warning"></i>Exposure Category Trend</h6>
                            <div style="height:280px;"><canvas id="categoryTrendChart"></canvas></div>
                        </div>
                    </div>
                </div>

                <div class="col-md-6 col-lg-6">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-vial me-2 text-info"></i>ARV Stock by Brand</h6>
                            <div style="height:280px;"><canvas id="stockChart"></canvas></div>
                        </div>
                    </div>
                </div>

                <div class="col-md-6 col-lg-6">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3"><i class="fa-solid fa-user-shield me-2 text-secondary"></i>Personnel</h6>
                            <div style="height:280px;"><canvas id="personnelChart"></canvas></div>
                        </div>
                    </div>
                </div>

                <!-- NEW: ARV Usage Trend -->
                <div class="col-12">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body">
                            <h6 class="fw-bold text-dark mb-3">
                                <i class="fa-solid fa-capsules me-2 text-danger"></i>ARV Usage Trend — Doses Used vs. Estimated Remaining Stock
                            </h6>
                            <p class="text-muted small mb-3">
                                "Remaining Stock" is reconstructed backward from today's live count and known doses administered in this range —
                                treat it as a usage trend, not an audited historical balance.
                            </p>
                            <div style="height:300px;"><canvas id="usageTrendChart"></canvas></div>
                        </div>
                    </div>
                </div>

            </div>

        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chartjs-plugin-datalabels@2.2.0/dist/chartjs-plugin-datalabels.min.js"></script>

    <script>
    const CHART_PATIENTS_BY_BRANCH      = <?= json_encode($chart_patients_by_branch, $json_flags) ?>;
    const CHART_RECORDS_VS_TRANSFERRED  = <?= json_encode($chart_records_vs_transferred, $json_flags) ?>;
    const CHART_STATUS                  = <?= json_encode($chart_status, $json_flags) ?>;
    const CHART_CATEGORY                = <?= json_encode($chart_category, $json_flags) ?>;
    const CHART_STOCK                   = <?= json_encode($chart_stock, $json_flags) ?>;
    const CHART_PERSONNEL               = <?= json_encode($chart_personnel, $json_flags) ?>;
    const CHART_REGISTRATION_TREND      = <?= json_encode($chart_registration_trend, $json_flags) ?>;
    const CHART_VACCINATION_TREND       = <?= json_encode($chart_vaccination_trend, $json_flags) ?>;
    const CHART_CATEGORY_TREND          = <?= json_encode($chart_category_trend, $json_flags) ?>;
    const CHART_USAGE_TREND             = <?= json_encode($chart_usage_trend, $json_flags) ?>;

    Chart.register(ChartDataLabels);
    Chart.defaults.font.family = "'Segoe UI', system-ui, sans-serif";

    // ── Shared pieces ────────────────────────────────────────────────────────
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

    function makePie(canvasId, labels, data, colors, showLegend = true) {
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
                        display: showLegend,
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

    // Lines: value above each point. Zeros are hidden. With more than 31 days
    // only the peak is labelled so the chart doesn't turn into a wall of numbers.
    function lineDataLabels(color) {
        return {
            align: 'top',
            anchor: 'end',
            offset: 4,
            clamp: true,
            color: color,
            font: { weight: 'bold', size: 11 },
            formatter: v => Number(v).toLocaleString(),
            display: ctx => {
                const arr = ctx.dataset.data;
                const v = Number(arr[ctx.dataIndex]) || 0;
                if (v === 0) return false;
                if (arr.length <= 31) return true;
                return v === Math.max(...arr.map(Number));
            }
        };
    }

    document.addEventListener('DOMContentLoaded', function () {

        // ── Custom range validation ───────────────────────────────────
        (function () {
            const form = document.getElementById('customRangeForm');
            if (!form) return;

            const startEl = form.elements['start'];
            const endEl   = form.elements['end'];
            const errEl   = document.getElementById('customRangeError');
            const MIN     = form.dataset.min;
            const MAX     = form.dataset.max;

            // ISO dates (YYYY-MM-DD) compare correctly as strings.
            function problem(el, name) {
                if (!el.value) return `${name} date is required.`;
                if (el.value < MIN) return `${name} date cannot be earlier than ${MIN}. Check the year.`;
                if (el.value > MAX) return `${name} date cannot be in the future.`;
                return '';
            }

            function validate() {
                const sMsg = problem(startEl, 'Start');
                const eMsg = problem(endEl, 'End');
                let msg = sMsg || eMsg;
                if (!msg && startEl.value > endEl.value) msg = 'Start date must be on or before the end date.';

                startEl.classList.toggle('is-invalid', !!sMsg);
                endEl.classList.toggle('is-invalid', !!eMsg);
                errEl.textContent = msg;
                errEl.classList.toggle('d-none', msg === '');
                return msg === '';
            }

            // Validate live, but only once the user has entered a value
            [startEl, endEl].forEach(el => el.addEventListener('input', () => { if (el.value) validate(); }));

            form.addEventListener('submit', function (e) {
                if (!validate()) e.preventDefault();
            });
        })();

        // ── Patients In Scope by Branch (All Branches view only) ──────
        const patientsCanvas = document.getElementById('patientsByBranchChart');
        if (patientsCanvas) {
            new Chart(patientsCanvas, {
                type: 'bar',
                data: {
                    labels: CHART_PATIENTS_BY_BRANCH.labels,
                    datasets: [{
                        label: 'Patients In Scope',
                        data: CHART_PATIENTS_BY_BRANCH.data,
                        backgroundColor: '#0d6efd',
                        borderRadius: 4,
                        maxBarThickness: 28,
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
                    scales: {
                        x: { ticks: { autoSkip: false, maxRotation: 60, minRotation: 45 } },
                        y: { beginAtZero: true, grace: '10%', ticks: { precision: 0 } }
                    }
                }
            });
        }

        // ── Patient Registration Trend ────────────────────────────────
        new Chart(document.getElementById('registrationTrendChart'), {
            type: 'line',
            data: {
                labels: CHART_REGISTRATION_TREND.labels,
                datasets: [{
                    label: 'New Patients',
                    data: CHART_REGISTRATION_TREND.data,
                    borderColor: '#0d6efd',
                    backgroundColor: 'rgba(13,110,253,0.12)',
                    fill: true,
                    tension: 0.3,
                    pointRadius: 3,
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
                    datalabels: lineDataLabels('#0d6efd')
                },
                scales: {
                    x: { ticks: { autoSkip: true, maxTicksLimit: 12 } },
                    y: { beginAtZero: true, grace: '15%', ticks: { precision: 0 } }
                }
            }
        });

        // ── Vaccination Trend ─────────────────────────────────────────
        new Chart(document.getElementById('vaccinationTrendChart'), {
            type: 'line',
            data: {
                labels: CHART_VACCINATION_TREND.labels,
                datasets: [{
                    label: 'Doses Administered',
                    data: CHART_VACCINATION_TREND.data,
                    borderColor: '#20c997',
                    backgroundColor: 'rgba(32,201,151,0.12)',
                    fill: true,
                    tension: 0.3,
                    pointRadius: 3,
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
                    datalabels: lineDataLabels('#14866a')
                },
                scales: {
                    x: { ticks: { autoSkip: true, maxTicksLimit: 12 } },
                    y: { beginAtZero: true, grace: '15%', ticks: { precision: 0 } }
                }
            }
        });

        // ── Pie charts ────────────────────────────────────────────────
        makePie('recordsVsTransferredChart',
                CHART_RECORDS_VS_TRANSFERRED.labels, CHART_RECORDS_VS_TRANSFERRED.data,
                ['#6c757d', '#0d6efd']);

        // Record Status: the numeric list under the chart already acts as the legend
        makePie('statusChart',
                CHART_STATUS.labels, CHART_STATUS.data, CHART_STATUS.colors, false);

        makePie('personnelChart',
                CHART_PERSONNEL.labels, CHART_PERSONNEL.data,
                ['#0d6efd', '#198754']);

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

        // ── Exposure Category Trend (multi-line) ──────────────────────
        new Chart(document.getElementById('categoryTrendChart'), {
            type: 'line',
            data: {
                labels: CHART_CATEGORY_TREND.labels,
                datasets: CHART_CATEGORY_TREND.datasets.map(ds => ({
                    label: ds.label,
                    data: ds.data,
                    borderColor: ds.color,
                    backgroundColor: ds.color,
                    tension: 0.3,
                    pointRadius: 3,
                    fill: false,
                    datalabels: lineDataLabels(ds.color)
                }))
            },
            options: {
                ...NO_HOVER,
                events: ['mousemove', 'click'],
                responsive: true,
                maintainAspectRatio: false,
                layout: { padding: { top: 22 } },
                // Keep points from enlarging on mouse-over; the only interaction is the legend
                elements: { point: { hoverRadius: 3, hoverBorderWidth: 1 } },
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { usePointStyle: true },
                        // Click a circle to show/hide that category's line
                        onClick: (e, legendItem, legend) => {
                            const chart = legend.chart;
                            const index = legendItem.datasetIndex;
                            chart.setDatasetVisibility(index, !chart.isDatasetVisible(index));
                            chart.update();
                        },
                        // Pointer cursor over the legend so it's obvious it's clickable
                        onHover: e => { e.native.target.style.cursor = 'pointer'; },
                        onLeave: e => { e.native.target.style.cursor = 'default'; }
                    },
                    tooltip: { enabled: false }
                },
                scales: {
                    x: { ticks: { autoSkip: true, maxTicksLimit: 14 } },
                    y: { beginAtZero: true, grace: '15%', ticks: { precision: 0 } }
                }
            }
        });

        // ── ARV Stock by Brand (horizontal bars) ──────────────────────
        new Chart(document.getElementById('stockChart'), {
            type: 'bar',
            data: {
                labels: CHART_STOCK.labels,
                datasets: [{
                    label: 'Quantity in Stock',
                    data: CHART_STOCK.data,
                    backgroundColor: CHART_STOCK.colors,
                    borderRadius: 4,
                    maxBarThickness: 40,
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

        // ── ARV Usage Trend (dual line, dual axis) ────────────────────
        const usageLast = CHART_USAGE_TREND.remaining.length - 1;
        new Chart(document.getElementById('usageTrendChart'), {
            type: 'line',
            data: {
                labels: CHART_USAGE_TREND.labels,
                datasets: [
                    {
                        label: 'Doses Used',
                        data: CHART_USAGE_TREND.used,
                        borderColor: '#dc3545',
                        backgroundColor: 'rgba(220,53,69,0.12)',
                        yAxisID: 'yUsed',
                        tension: 0.3,
                        pointRadius: 3,
                        fill: true,
                        datalabels: lineDataLabels('#dc3545')
                    },
                    {
                        label: 'Estimated Remaining Stock',
                        data: CHART_USAGE_TREND.remaining,
                        borderColor: '#0d6efd',
                        backgroundColor: 'transparent',
                        yAxisID: 'yRemaining',
                        tension: 0.3,
                        pointRadius: 3,
                        borderDash: [4, 3],
                        // Label only the first and last point of the remaining-stock line
                        datalabels: {
                            align: 'bottom',
                            anchor: 'start',
                            offset: 4,
                            clamp: true,
                            color: '#0d6efd',
                            font: { weight: 'bold', size: 11 },
                            formatter: v => Number(v).toLocaleString(),
                            display: ctx => ctx.dataIndex === 0 || ctx.dataIndex === usageLast
                        }
                    }
                ]
            },
            options: {
                ...NO_HOVER,
                events: ['mousemove', 'click'],
                responsive: true,
                maintainAspectRatio: false,
                layout: { padding: { top: 22, bottom: 8 } },
                // Keep points from enlarging on mouse-over; the only interaction is the legend
                elements: { point: { hoverRadius: 3, hoverBorderWidth: 1 } },
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { usePointStyle: true },
                        // Click a circle to show/hide that line (Chart.js default behavior, made explicit)
                        onClick: (e, legendItem, legend) => {
                            const chart = legend.chart;
                            const index = legendItem.datasetIndex;
                            chart.setDatasetVisibility(index, !chart.isDatasetVisible(index));
                            chart.update();
                        },
                        // Pointer cursor over the legend so it's obvious it's clickable
                        onHover: e => { e.native.target.style.cursor = 'pointer'; },
                        onLeave: e => { e.native.target.style.cursor = 'default'; }
                    },
                    tooltip: { enabled: false }
                },
                scales: {
                    x: { ticks: { autoSkip: true, maxTicksLimit: 14 } },
                    yUsed:      { position: 'left',  beginAtZero: true, grace: '15%', ticks: { precision: 0 }, title: { display: true, text: 'Doses Used' } },
                    yRemaining: { position: 'right', beginAtZero: true, grace: '10%', ticks: { precision: 0 }, title: { display: true, text: 'Remaining Stock' }, grid: { drawOnChartArea: false } }
                }
            }
        });
    });
</script>
</body>
</html>