<?php
// patient/patient_dashboard.php
declare(strict_types=1);

require_once __DIR__ . '/../auth/guard.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/scheduled_tasks.php';

guard_require_role('Patient');

$db = getDBConnection();
runLoginCleanupIfDue($db);

// ── Age calculator (same as patient_my_record.php) ───────────────────────────
function calcAge(string $dob): int {
    if ($dob === '' || $dob === '—') return 0;
    try {
        $birth = new DateTime($dob);
        $today = new DateTime('today');
        return (int) $birth->diff($today)->y;
    } catch (Exception $e) {
        return 0;
    }
}

$catMap = [
    'I'       => 'badge-cat-i',
    'II'      => 'badge-cat-ii',
    'III'     => 'badge-cat-iii',
    'Booster' => 'badge-cat-booster',
];
$statusMap = [
    'Ongoing'    => 'badge-ongoing',
    'Completed'  => 'badge-completed',
    'Incomplete' => 'badge-incomplete',
];

// ── Dose schedule per exposure category ───────────────────────────────────────
function doseSchedule(string $category): array {
    if ($category === 'I')       return [];
    if ($category === 'Booster') return ['Day 0', 'Day 3'];
    return ['Day 0', 'Day 3', 'Day 7', 'Day 21/28'];
}

// Figures out the next pending dose (if any) and its expected due date,
// projected from the Day 0 date (falling back to date of exposure) plus
// the standard offset for that dose.
function nextDoseInfo(array $latest): array {
    $schedule = doseSchedule($latest['exp_category']);
    if (empty($schedule) || $latest['record_status'] === 'Completed') {
        return ['label' => null];
    }

    $offsets  = ['Day 0' => 0, 'Day 3' => 3, 'Day 7' => 7, 'Day 21/28' => 21];
    $baseline = $latest['doses']['Day 0']['date'] ?? '';
    if ($baseline === '') $baseline = $latest['date_exposure'];

    foreach ($schedule as $label) {
        $d = $latest['doses'][$label] ?? null;
        if ($d && $d['date'] !== '') continue; // already administered

        $due     = null;
        $overdue = false;
        if ($baseline !== '') {
            try {
                $dt = new DateTime($baseline);
                $dt->modify('+' . $offsets[$label] . ' days');
                $due     = $dt->format('Y-m-d');
                $overdue = (new DateTime($due)) < new DateTime('today');
            } catch (Exception $e) {}
        }
        return ['label' => $label, 'due' => $due, 'overdue' => $overdue];
    }
    return ['label' => null]; // schedule fully completed
}

// ── Fetch the patient's own account row ───────────────────────────────────────
$stmt = $db->prepare(
    "SELECT id, patient_id, username, full_name, full_name_idx, birthdate, gender,
            contact, address, email, linked_record_no, profile_image
     FROM patient WHERE patient_id = ? LIMIT 1"
);
$stmt->bind_param('s', $_SESSION['user_id']);
$stmt->execute();
$patient = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$patient) {
    http_response_code(404);
    die('Patient account not found.');
}

$acct = [
    'patient_id'  => $patient['patient_id'],
    'username'    => $patient['username'],
    'full_name'   => Encryption::decrypt($patient['full_name']),
    'birthdate'   => $patient['birthdate'] ? Encryption::decrypt($patient['birthdate']) : '',
    'gender'      => $patient['gender'] ?? '',
    // 'profile_url' => $patient['profile_image']
    //                     ? '/Ivax_Medical_Solution/' . ltrim($patient['profile_image'], '/')
    //                     : null,
    'profile_url' => $patient['profile_image']
                        ? '/' . ltrim($patient['profile_image'], '/')
                        : null,
];
$age = calcAge($acct['birthdate']);

// ── Fetch this patient's vaccination episodes (lightweight — just what the
//    dashboard needs, not the full detail patient_my_record.php loads) ───────
$vaccinations   = [];
$total_episodes = 0;

if (!empty($patient['full_name_idx'])) {
    $stmt = $db->prepare(
        "SELECT id, patient_no, exp_category, record_status, date_exposure,
                initial_branch, transferred_branch, created_at
         FROM patient_record
         WHERE patient_name_idx = ?
         ORDER BY created_at DESC"
    );
    $stmt->bind_param('s', $patient['full_name_idx']);
    $stmt->execute();
    $rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $stmt->close();

    $total_episodes = count($rows);

    if (!empty($rows)) {
        $top = $rows[0];
        $latest = [
            'id'                 => $top['id'],
            'patient_no'         => $top['patient_no'],
            'exp_category'       => Encryption::decrypt($top['exp_category']),
            'record_status'      => Encryption::decrypt($top['record_status']),
            'date_exposure'      => $top['date_exposure'] ? Encryption::decrypt($top['date_exposure']) : '',
            'initial_branch'     => Encryption::decrypt($top['initial_branch']),
            'transferred_branch' => $top['transferred_branch'] ? Encryption::decrypt($top['transferred_branch']) : '',
        ];

        $dstmt = $db->prepare(
            "SELECT dose_label, dose_date, dose_site, dose_brand
             FROM vaccination_doses
             WHERE record_id = ?
             ORDER BY FIELD(dose_label,'Day 0','Day 3','Day 7','Day 21/28')"
        );
        $dstmt->bind_param('s', $top['id']);
        $dstmt->execute();
        $doseRows = $dstmt->get_result()->fetch_all(MYSQLI_ASSOC);
        $dstmt->close();

        $doseMap = [];
        foreach ($doseRows as $d) {
            $doseMap[$d['dose_label']] = [
                'date'  => $d['dose_date'] ?? '',
                'site'  => $d['dose_site']  ? Encryption::decrypt($d['dose_site'])  : '',
                'brand' => $d['dose_brand'] ? Encryption::decrypt($d['dose_brand']) : '',
            ];
        }
        $latest['doses'] = $doseMap;
    }
}

$schedule    = isset($latest) ? doseSchedule($latest['exp_category']) : [];
$doses_done  = 0;
if (isset($latest)) {
    foreach ($schedule as $label) {
        if (!empty($latest['doses'][$label]['date'])) $doses_done++;
    }
}
$next_dose = isset($latest) ? nextDoseInfo($latest) : ['label' => null];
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
    <link rel="stylesheet" href="patient.css">
    <link rel="stylesheet" href="../mobile-optimizations.css">
</head>
<body>

    <?php include 'patient-sidebar.php'; ?>

    <div class="main-wrapper">
        <?php include 'patient-header.php'; ?>

        <div class="container-fluid px-4 py-3 overflow-y-auto" style="height: calc(100vh - 60px);">

            <div class="mb-4 d-flex flex-wrap align-items-center gap-3">
                <!-- <div class="profile-img-wrapper" id="dashPhotoWrapper" style="width:56px;height:56px;cursor:pointer;"
                     data-bs-toggle="modal" data-bs-target="#photoModal" title="Change photo">
                    <?php if ($acct['profile_url']): ?>
                        <img src="<?= htmlspecialchars($acct['profile_url']) ?>" alt=""
                             style="width:56px;height:56px;object-fit:cover;border-radius:50%;">
                    <?php else: ?>
                        <div class="d-flex align-items-center justify-content-center"
                             style="width:56px;height:56px;border-radius:50%;background:#f1f3f5;">
                            <i class="fa-solid fa-user-tie fs-4 text-secondary"></i>
                        </div>
                    <?php endif; ?>
                </div> -->
                <div>
                    <h4 class="fw-bold text-dark mb-1">
                        <i class="fa-solid fa-house me-2 text-primary"></i>Welcome, <?= htmlspecialchars($acct['full_name']) ?>
                    </h4>
                    <p class="text-muted small mb-0">
                        Patient No. <strong class="font-monospace"><?= htmlspecialchars($patient['linked_record_no'] ?? '—') ?></strong>
                        &nbsp;·&nbsp; Age <?= $age > 0 ? $age : '—' ?>
                    </p>
                </div>
            </div>

            <!-- ── Overdue dose alert ─────────────────────────────────────── -->
            <?php if (!empty($next_dose['label']) && !empty($next_dose['overdue'])): ?>
            <div class="alert alert-danger border-0 rounded-3 py-2 px-3 mb-3 small d-flex align-items-center gap-2">
                <i class="fa-solid fa-triangle-exclamation"></i>
                <span>
                    Your <strong><?= htmlspecialchars($next_dose['label']) ?></strong> dose was due on
                    <strong><?= htmlspecialchars($next_dose['due']) ?></strong>. Please visit your branch as soon as possible.
                </span>
            </div>
            <?php elseif (!empty($next_dose['label']) && !empty($next_dose['due'])): ?>
            <div class="alert alert-warning border-0 rounded-3 py-2 px-3 mb-3 small d-flex align-items-center gap-2">
                <i class="fa-solid fa-calendar-day"></i>
                <span>
                    Your next dose (<strong><?= htmlspecialchars($next_dose['label']) ?></strong>) is on
                    <strong><?= htmlspecialchars($next_dose['due']) ?></strong>.
                </span>
            </div>
            <?php endif; ?>

            <!-- ── Summary cards ──────────────────────────────────────────── -->
            <div class="row g-3 mb-4">
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Vaccination Episodes</div>
                            <div class="fs-4 fw-bold text-dark"><?= number_format($total_episodes) ?></div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Current Status</div>
                            <div class="fs-6 fw-bold">
                                <?php if (isset($latest)): ?>
                                <span class="badge rounded-pill px-2 py-1 <?= $statusMap[$latest['record_status']] ?? 'bg-secondary-subtle text-secondary' ?>">
                                    <?= htmlspecialchars($latest['record_status']) ?>
                                </span>
                                <?php else: ?>
                                <span class="text-muted">—</span>
                                <?php endif; ?>
                            </div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Category</div>
                            <div class="fs-6 fw-bold">
                                <?php if (isset($latest)): ?>
                                <span class="badge rounded-pill px-2 py-1 <?= $catMap[$latest['exp_category']] ?? 'bg-secondary-subtle text-secondary' ?>">
                                    Cat. <?= htmlspecialchars($latest['exp_category']) ?>
                                </span>
                                <?php else: ?>
                                <span class="text-muted">—</span>
                                <?php endif; ?>
                            </div>
                        </div>
                    </div>
                </div>
                <div class="col-6 col-md-3">
                    <div class="card border-0 shadow-sm rounded-3 h-100">
                        <div class="card-body py-3 px-4">
                            <div class="text-muted small text-uppercase fw-semibold mb-1">Doses Completed</div>
                            <div class="fs-4 fw-bold text-dark">
                                <?= isset($latest) && !empty($schedule) ? $doses_done . ' / ' . count($schedule) : '—' ?>
                            </div>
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
                            <a href="patient_my_record.php"
                               class="d-flex flex-column align-items-center justify-content-center text-decoration-none rounded-3 border p-3 h-100 quick-action-card">
                                <i class="fa-solid fa-book-medical fa-lg text-primary mb-2"></i>
                                <span class="fw-semibold text-dark small text-center">View My Record</span>
                            </a>
                        </div>

                        <div class="col-6 col-md-3">
                            <div class="dropdown h-100">
                                <a href="#" data-bs-toggle="dropdown"
                                   class="d-flex flex-column align-items-center justify-content-center text-decoration-none rounded-3 border p-3 h-100 quick-action-card">
                                    <i class="fa-solid fa-file-export fa-lg text-success mb-2"></i>
                                    <span class="fw-semibold text-dark small text-center">Generate Report</span>
                                </a>
                                <ul class="dropdown-menu">
                                    <li><h6 class="dropdown-header">Current Record</h6></li>
                                    <li><a class="dropdown-item dash-report-link" href="#" data-kind="pdf_record"><i class="fa-solid fa-file-pdf text-danger me-2"></i>PDF Report</a></li>
                                    <li><a class="dropdown-item dash-report-link" href="#" data-kind="xlsx_record"><i class="fa-solid fa-file-excel text-success me-2"></i>Excel Report</a></li>
                                    <li><hr class="dropdown-divider"></li>
                                    <li><h6 class="dropdown-header">Full History</h6></li>
                                    <li><a class="dropdown-item dash-report-link" href="#" data-kind="pdf_patient"><i class="fa-solid fa-file-pdf text-danger me-2"></i>PDF Report</a></li>
                                    <li><a class="dropdown-item dash-report-link" href="#" data-kind="xlsx_patient"><i class="fa-solid fa-file-excel text-success me-2"></i>Excel Report</a></li>
                                </ul>
                            </div>
                        </div>

                        <div class="col-6 col-md-3">
                            <a href="#" data-bs-toggle="modal" data-bs-target="#dashCredentialsModal"
                            class="d-flex flex-column align-items-center justify-content-center text-decoration-none rounded-3 border p-3 h-100 quick-action-card">
                                <i class="fa-solid fa-key fa-lg text-secondary mb-2"></i>
                                <span class="fw-semibold text-dark small text-center">Update My Credentials</span>
                            </a>
                        </div>

                        <div class="col-6 col-md-3">
                            <a href="#" data-bs-toggle="modal" data-bs-target="#photoModal"
                               class="d-flex flex-column align-items-center justify-content-center text-decoration-none rounded-3 border p-3 h-100 quick-action-card">
                                <i class="fa-solid fa-camera fa-lg text-info mb-2"></i>
                                <span class="fw-semibold text-dark small text-center">Change Profile Photo</span>
                            </a>
                        </div>

                    </div>
                </div>
            </div>

            <!-- ── Current Vaccination snapshot ───────────────────────────── -->
            <?php if (isset($latest)): ?>
            <div class="card border-0 shadow-sm rounded-3">
                <div class="card-body">
                    <div class="d-flex justify-content-between align-items-center border-bottom pb-2 mb-3">
                        <h6 class="fw-bold text-dark mb-0"><i class="fa-solid fa-syringe me-2 text-primary"></i>Current Vaccination Track</h6>
                        <a href="patient_my_record.php" class="small text-primary text-decoration-none">
                            View full details <i class="fa-solid fa-arrow-up-right-from-square ms-1"></i>
                        </a>
                    </div>

                    <?php if (empty($schedule)): ?>
                        <p class="text-muted small mb-0">Category I exposure — no vaccination series required. Continue observing the animal for 14 days.</p>
                    <?php else: ?>
                    <div class="row g-2">
                        <?php foreach ($schedule as $label):
                            $d = $latest['doses'][$label] ?? null;
                            $given = $d && $d['date'] !== ''; ?>
                        <div class="col-6 col-md-3">
                            <div class="border rounded-3 p-2 h-100 <?= $given ? 'border-success-subtle bg-success bg-opacity-10' : '' ?>">
                                <div class="d-flex justify-content-between align-items-center">
                                    <span class="fw-semibold small text-dark"><?= htmlspecialchars($label) ?></span>
                                    <?php if ($given): ?><i class="fa-solid fa-circle-check text-success"></i><?php endif; ?>
                                </div>
                                <?php if ($given): ?>
                                    <div class="text-dark small"><?= htmlspecialchars($d['date']) ?></div>
                                    <div class="text-muted" style="font-size:.75rem;">
                                        <?= htmlspecialchars($d['brand'] !== '' ? $d['brand'] : '—') ?>
                                    </div>
                                <?php else: ?>
                                    <div class="text-muted small">Pending</div>
                                <?php endif; ?>
                            </div>
                        </div>
                        <?php endforeach; ?>
                    </div>
                    <?php endif; ?>
                </div>
            </div>
            <?php else: ?>
            <div class="card border-0 shadow-sm rounded-3">
                <div class="card-body text-center text-muted py-5">
                    <i class="fa-solid fa-folder-open fa-2x mb-2"></i>
                    <div>No clinical records found yet.</div>
                </div>
            </div>
            <?php endif; ?>

        </div>
    </div>

<!-- ════════════════════════════════════════════════════════════════════
     UPDATE CREDENTIALS MODAL — self-service via auth/reset_user_pass.php
═══════════════════════════════════════════════════════════════════════ -->
<div class="modal fade" id="dashCredentialsModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-dialog-centered">
        <div class="modal-content border-0 shadow rounded-4">
            <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                <h5 class="modal-title fw-bold text-dark"><i class="fa-solid fa-key me-2"></i>Update Credentials</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
            </div>
            <form id="dashCredentialsForm" autocomplete="off">
                <div class="modal-body px-4 py-3">
                    <div id="dashCredAlert" class="alert small py-2 px-3 rounded-3 mb-3" style="display:none;"></div>

                    <div class="mb-3">
                        <label class="form-label small text-secondary fw-semibold">Current Password <span class="text-danger">*</span></label>
                        <input type="password" id="dash_cred_current_password" class="form-control" required autocomplete="current-password">
                    </div>
                    <div class="mb-3">
                        <label class="form-label small text-secondary fw-semibold">New Username</label>
                        <input type="text" id="dash_cred_new_username" class="form-control" value="<?= htmlspecialchars($acct['username']) ?>" autocomplete="username">
                    </div>
                    <div class="mb-3">
                        <label class="form-label small text-secondary fw-semibold">New Password</label>
                        <input type="password" id="dash_cred_new_password" class="form-control" placeholder="Leave blank to keep current password" minlength="8" autocomplete="new-password">
                    </div>
                    <div class="mb-1">
                        <label class="form-label small text-secondary fw-semibold">Confirm New Password</label>
                        <input type="password" id="dash_cred_new_password_confirm" class="form-control" placeholder="Re-enter new password" minlength="8" autocomplete="new-password">
                    </div>
                </div>
                <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                    <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" class="btn btn-primary rounded-3 px-4 py-2 fw-medium" id="dashCredSaveBtn">
                        <i class="fa-solid fa-floppy-disk me-2"></i>Save Changes
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>

    <!-- ════════════════════════════════════════════════════════════════════
         CHANGE PROFILE PHOTO MODAL — via auth/upload-profile.php
    ═══════════════════════════════════════════════════════════════════════ -->
    <div class="modal fade" id="photoModal" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content border-0 shadow rounded-4">
                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark"><i class="fa-solid fa-camera me-2"></i>Change Profile Photo</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <form id="photoForm">
                    <div class="modal-body px-4 py-3 text-center">
                        <div id="photoAlert" class="alert small py-2 px-3 rounded-3 mb-3 text-start" style="display:none;"></div>

                        <img id="photoPreview"
                             src="<?= $acct['profile_url'] ? htmlspecialchars($acct['profile_url']) : '' ?>"
                             alt=""
                             style="width:120px;height:120px;object-fit:cover;border-radius:50%;background:#f1f3f5; <?= $acct['profile_url'] ? '' : 'display:none;' ?>">
                        <i class="fa-solid fa-user-tie fs-1 text-secondary" id="photoPreviewFallback"
                           style="<?= $acct['profile_url'] ? 'display:none;' : '' ?>"></i>

                        <div class="mt-3">
                            <input type="file" id="photo_file" name="profile_image" accept="image/jpeg,image/png,image/gif,image/webp" class="form-control" required>
                            <div class="form-text text-muted">JPG, PNG, GIF, or WebP.</div>
                        </div>
                    </div>
                    <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                        <button type="button" class="btn btn-secondary rounded-3 px-4 py-2 fw-medium" data-bs-dismiss="modal">Cancel</button>
                        <button type="submit" class="btn btn-primary rounded-3 px-4 py-2 fw-medium" id="photoSaveBtn">
                            <i class="fa-solid fa-upload me-2"></i>Upload
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
    <script>
    document.addEventListener('DOMContentLoaded', function () {

        // ── Generate Report links ───────────────────────────────────────────
        const REPORT_URL = '../admin/report_handler.php';
        const RECORD_ID  = <?= isset($latest) ? json_encode($latest['id']) : 'null' ?>;

        document.querySelectorAll('.dash-report-link').forEach(function (link) {
            link.addEventListener('click', function (e) {
                e.preventDefault();
                if (!RECORD_ID) return;
                window.location.href = REPORT_URL + '?action=' + this.dataset.kind + '&record_id=' + encodeURIComponent(RECORD_ID);
            });
        });

        // ── Update Credentials ──────────────────────────────────────────────
        const credForm  = document.getElementById('dashCredentialsForm');
        const credAlert = document.getElementById('dashCredAlert');
        const credBtn   = document.getElementById('dashCredSaveBtn');

        credForm.addEventListener('submit', async function (e) {
            e.preventDefault();
            credAlert.style.display = 'none';

            const currentPassword = document.getElementById('dash_cred_current_password').value;
            const newUsername     = document.getElementById('dash_cred_new_username').value.trim();
            const newPassword     = document.getElementById('dash_cred_new_password').value;
            const confirmPassword = document.getElementById('dash_cred_new_password_confirm').value;

            if (newPassword !== '' && newPassword !== confirmPassword) {
                credAlert.className = 'alert alert-danger small py-2 px-3 rounded-3 mb-3';
                credAlert.textContent = 'New passwords do not match.';
                credAlert.style.display = '';
                return;
            }

            credBtn.disabled = true;
            credBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Saving…';

            try {
                const resp = await fetch('/ivax_auth/auth/reset_user_pass.php', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-Requested-With': 'XMLHttpRequest'
                    },
                    credentials: 'same-origin',
                    body: JSON.stringify({
                        current_password: currentPassword,
                        new_username: newUsername,
                        new_password: newPassword,
                    }),
                });
                const data = await resp.json();

                credAlert.className = 'alert small py-2 px-3 rounded-3 mb-3 ' + (data.success ? 'alert-success' : 'alert-danger');
                credAlert.textContent = data.message || (data.success ? 'Updated.' : 'Something went wrong.');
                credAlert.style.display = '';

                if (data.success) {
                    document.getElementById('dash_cred_current_password').value = '';
                    document.getElementById('dash_cred_new_password').value = '';
                    document.getElementById('dash_cred_new_password_confirm').value = '';
                    setTimeout(() => window.location.reload(), 1200);
                }
            } catch (err) {
                credAlert.className = 'alert alert-danger small py-2 px-3 rounded-3 mb-3';
                credAlert.textContent = 'Network error. Please try again.';
                credAlert.style.display = '';
            } finally {
                credBtn.disabled = false;
                credBtn.innerHTML = '<i class="fa-solid fa-floppy-disk me-2"></i>Save Changes';
            }
        });

        // ── Change Profile Photo ────────────────────────────────────────────
        const photoForm     = document.getElementById('photoForm');
        const photoAlert    = document.getElementById('photoAlert');
        const photoBtn      = document.getElementById('photoSaveBtn');
        const photoFileInp  = document.getElementById('photo_file');
        const photoPreview  = document.getElementById('photoPreview');
        const photoFallback = document.getElementById('photoPreviewFallback');

        photoFileInp.addEventListener('change', function () {
            const file = this.files[0];
            if (!file) return;
            const reader = new FileReader();
            reader.onload = function (e) {
                photoPreview.src = e.target.result;
                photoPreview.style.display = '';
                photoFallback.style.display = 'none';
            };
            reader.readAsDataURL(file);
        });

        photoForm.addEventListener('submit', async function (e) {
            e.preventDefault();
            photoAlert.style.display = 'none';

            const file = photoFileInp.files[0];
            if (!file) return;

            const fd = new FormData();
            fd.append('profile_image', file);

            photoBtn.disabled = true;
            photoBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Uploading…';

            try {
                const resp = await fetch('../auth/upload-profile.php', {
                    method: 'POST',
                    credentials: 'same-origin',
                    body: fd,
                });
                const data = await resp.json();

                photoAlert.className = 'alert small py-2 px-3 rounded-3 mb-3 text-start ' + (data.success ? 'alert-success' : 'alert-danger');
                photoAlert.textContent = data.success ? 'Photo updated.' : (data.error || 'Upload failed.');
                photoAlert.style.display = '';

                if (data.success) {
                    setTimeout(() => window.location.reload(), 900);
                }
            } catch (err) {
                photoAlert.className = 'alert alert-danger small py-2 px-3 rounded-3 mb-3 text-start';
                photoAlert.textContent = 'Network error. Please try again.';
                photoAlert.style.display = '';
            } finally {
                photoBtn.disabled = false;
                photoBtn.innerHTML = '<i class="fa-solid fa-upload me-2"></i>Upload';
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