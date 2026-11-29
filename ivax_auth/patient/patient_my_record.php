<?php
// patient/patient_my_record.php
// "My Record" — shows the logged-in patient's own info + full history.
// Read-only: patients can view but never edit/delete.

declare(strict_types=1);

require_once __DIR__ . '/../auth/guard.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/blind_index.php';

guard_require_role('Patient');

$db = getDBConnection();

// ── CSRF token for the profile form ───────────────────────────────────────────
if (empty($_SESSION['csrf_profile'])) {
    $_SESSION['csrf_profile'] = bin2hex(random_bytes(32));
}

// ── ACTION: update_my_profile ─────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'update_my_profile') {

    $fail = function (string $msg): never {
        $_SESSION['flash_error'] = $msg;
        header('Location: patient_my_record.php');
        exit;
    };

    if (!hash_equals($_SESSION['csrf_profile'], (string)($_POST['csrf'] ?? ''))) {
        $fail('Invalid request. Please reload the page and try again.');
    }

    // $dob     = trim($_POST['dob']     ?? '');
    // $gender  = trim($_POST['gender']  ?? '');
    $contact = trim($_POST['contact'] ?? '');
    $address = trim($_POST['address'] ?? '');
    $email   = trim($_POST['email']   ?? '');

    // ── Validation ────────────────────────────────────────────────────────
    // if ($dob === '' || $gender === '' || $contact === '' || $address === '' || $email === '') {
    //     $fail('All profile fields are required.');
    // }
    if ($contact === '' || $address === '' || $email === '') {
        $fail('All profile fields are required.');
    }

    // $d = DateTime::createFromFormat('Y-m-d', $dob);
    // if (!$d || $d->format('Y-m-d') !== $dob) {
    //     $fail('Please enter a valid date of birth.');
    // }
    // $today = new DateTime('today');
    // if ($d > $today || $d->diff($today)->y > 120) {
    //     $fail('Date of birth is out of range.');
    // }

    // if (!in_array($gender, ['Male', 'Female'], true)) {
    //     $fail('Please select a valid gender.');
    // }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 254) {
        $fail('Please enter a valid email address.');
    }

    // $contactDigits = preg_replace('/\D/', '', $contact);
    // if (!preg_match('/^[0-9+\-\s()]+$/', $contact) || strlen($contactDigits) < 7 || strlen($contactDigits) > 15) {
    //     $fail('Please enter a valid contact number.');
    // }

    $contactDigits = preg_replace('/\D/', '', $contact);
    if (!preg_match('/^639\d{9}$/', $contactDigits)) {
        $fail('Please enter a valid contact number (9 digits after +63 9).');
    }
    $contact = '+63 9' . substr($contactDigits, 3, 2) . ' '
         . substr($contactDigits, 5, 3) . ' '
         . substr($contactDigits, 8, 4);

    if (mb_strlen($address) > 255) {
        $fail('Address is too long (max 255 characters).');
    }

    // ── Look up this patient's own account (never trust a posted ID) ──────
    $pst = $db->prepare("SELECT id, full_name_idx FROM patient WHERE patient_id = ? LIMIT 1");
    $pst->bind_param('s', $_SESSION['user_id']);
    $pst->execute();
    $me = $pst->get_result()->fetch_assoc();
    $pst->close();
    if (!$me) $fail('Account not found.');

    // ── Encrypt + blind-index (same scheme as record_handler.php) ─────────
    // $encDob     = Encryption::encrypt($dob);
    // $encGender  = Encryption::encrypt($gender);
    $encContact = Encryption::encrypt($contact);
    $encAddress = Encryption::encrypt($address);
    $encEmail   = Encryption::encrypt($email);
    $contactIdx = BlindIndex::of($contact, 'contact');
    // $genderIdx  = BlindIndex::of($gender,  'gender');

    $db->begin_transaction();
    try {
        // 1) Portal account
        $u = $db->prepare(
            "UPDATE patient
            SET contact = ?, contact_idx = ?, address = ?, email = ?
            WHERE id = ?"
        );
        $u->bind_param('sssss', $encContact, $contactIdx, $encAddress, $encEmail, $me['id']);
        if (!$u->execute()) throw new RuntimeException($u->error);
        $u->close();

        // 2) Keep every clinical record for this patient in sync
        if (!empty($me['full_name_idx'])) {
            $r = $db->prepare(
                "UPDATE patient_record
                SET contact = ?, contact_idx = ?, address = ?, email = ?
                WHERE patient_name_idx = ?"
            );
            $r->bind_param('sssss', $encContact, $contactIdx, $encAddress, $encEmail, $me['full_name_idx']);
            if (!$r->execute()) throw new RuntimeException($r->error);
            $r->close();
        }

        $db->commit();
    } catch (Throwable $e) {
        $db->rollback();
        error_log('update_my_profile failed: ' . $e->getMessage());
        $fail('Could not update your profile. Please try again.');
    }

    $_SESSION['flash_success'] = 'Your profile has been updated.';
    header('Location: patient_my_record.php');
    exit;
}

// ── Flash messages ────────────────────────────────────────────────────────────
$flashSuccess = $_SESSION['flash_success'] ?? null;
$flashError   = $_SESSION['flash_error']   ?? null;
unset($_SESSION['flash_success'], $_SESSION['flash_error']);

// ── Age calculator ────────────────────────────────────────────────────────────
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

// ── Fetch the patient's own account row ───────────────────────────────────────
// $_SESSION['user_id'] holds the patient_id (e.g. "PT-000123"), verified
// against username by guard_verify_identity() on every page load.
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
    // Shouldn't happen — guard already verified identity — but fail safely.
    http_response_code(404);
    die('Patient account not found.');
}

$acct = [
    'patient_id'   => $patient['patient_id'],
    'username'     => $patient['username'],
    'full_name'    => Encryption::decrypt($patient['full_name']),
    'birthdate'    => $patient['birthdate'] ? Encryption::decrypt($patient['birthdate']) : '',
    'gender'       => $patient['gender'] ?? '', // stored plain on this table
    'contact'      => $patient['contact'] ? Encryption::decrypt($patient['contact']) : '',
    'address'      => $patient['address'] ? Encryption::decrypt($patient['address']) : '',
    'email'        => $patient['email'] ? Encryption::decrypt($patient['email']) : '',
    // 'profile_url'  => $patient['profile_image']
    //                     ? '/Ivax_Medical_Solution/' . ltrim($patient['profile_image'], '/')
    //                     : null,
        'profile_url'  => $patient['profile_image']
                        ? '/' . ltrim($patient['profile_image'], '/')
                        : null,
];

// ── Fetch every clinical vaccination linked to this patient ──────────────────────
// patient_name_idx is the same blind index used everywhere else to group
// a person's vaccinations together (see record_handler.php lookup_patient).
$vaccinations = [];
if ($patient['full_name_idx'] !== null && $patient['full_name_idx'] !== '') {
    $stmt = $db->prepare(
        "SELECT * FROM patient_record WHERE patient_name_idx = ? ORDER BY created_at DESC"
    );
    $stmt->bind_param('s', $patient['full_name_idx']);
    $stmt->execute();
    $rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $stmt->close();

    foreach ($rows as $row) {
        $rec = [
            'id'                  => $row['id'],
            'patient_no'          => $row['patient_no'],
            'dob'                 => Encryption::decrypt($row['dob']),
            'gender'              => Encryption::decrypt($row['gender']),
            'contact'             => $row['contact'] ? Encryption::decrypt($row['contact']) : '',
            'address'             => $row['address'] ? Encryption::decrypt($row['address']) : '',
            'email'               => $row['email'] ? Encryption::decrypt($row['email']) : '',
            'initial_branch'      => Encryption::decrypt($row['initial_branch']),
            'transferred_branch'  => $row['transferred_branch'] ? Encryption::decrypt($row['transferred_branch']) : '',
            'date_exposure'       => $row['date_exposure'] ? Encryption::decrypt($row['date_exposure']) : '',
            'place_exposure'      => $row['place_exposure'] ? Encryption::decrypt($row['place_exposure']) : '',
            'type_exposure'       => $row['type_exposure'] ? Encryption::decrypt($row['type_exposure']) : '',
            'source_exposure'     => $row['source_exposure'] ? Encryption::decrypt($row['source_exposure']) : '',
            'bite_location'       => $row['bite_location'] ? Encryption::decrypt($row['bite_location']) : '',
            'exp_category'        => Encryption::decrypt($row['exp_category']),
            'pro_designation'     => Encryption::decrypt($row['pro_designation']),
            'last_arv_date'       => $row['last_arv_date'] ? Encryption::decrypt($row['last_arv_date']) : '',
            'prev_arv_brand'      => $row['prev_arv_brand'] ? Encryption::decrypt($row['prev_arv_brand']) : '',
            'tig_date'            => $row['tig_date'] ? Encryption::decrypt($row['tig_date']) : '',
            'tig_site'            => $row['tig_site'] ? Encryption::decrypt($row['tig_site']) : '',
            'tig_type'            => $row['tig_type'] ? Encryption::decrypt($row['tig_type']) : '',
            'rig_type'            => $row['rig_type'] ? Encryption::decrypt($row['rig_type']) : '',
            'wound_infilt'        => (bool) $row['wound_infilt'],
            'weight_based'        => (bool) $row['weight_based'],
            'erig_dosage'         => $row['erig_dosage'] ? Encryption::decrypt($row['erig_dosage']) : '',
            'rig_administered_by' => $row['rig_administered_by'] ? Encryption::decrypt($row['rig_administered_by']) : '',
            'record_status'       => Encryption::decrypt($row['record_status']),
            'animal_status'       => $row['animal_status'] ? Encryption::decrypt($row['animal_status']) : '',
            'remarks'             => $row['remarks'] ? Encryption::decrypt($row['remarks']) : '',
            'created_at'          => $row['created_at'],
        ];
        $rec['age'] = calcAge($rec['dob']);

        // Doses for this vaccination
        $dstmt = $db->prepare(
            "SELECT dose_label, dose_date, dose_site, dose_brand
             FROM vaccination_doses
             WHERE record_id = ?
             ORDER BY FIELD(dose_label,'Day 0','Day 3','Day 7','Day 21/28')"
        );
        $dstmt->bind_param('s', $row['id']);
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
        $rec['doses'] = $doseMap;

        // Last dose actually administered, by date
        $lastDoseLabel = '—';
        $lastDoseDate  = null;
        foreach ($doseMap as $label => $d) {
            if ($d['date'] === '') continue;
            if ($lastDoseDate === null || $d['date'] > $lastDoseDate) {
                $lastDoseDate  = $d['date'];
                $lastDoseLabel = $label;
            }
        }
        $rec['last_dose']      = $lastDoseLabel;
        $rec['last_dose_date'] = $lastDoseDate ?? '';

        $vaccinations[] = $rec;
    }
}

$latest = $vaccinations[0] ?? null;
$age    = calcAge($acct['birthdate']);

$_d9 = preg_replace('/\D/', '', $acct['contact']);
$_d9 = strlen($_d9) >= 9 ? substr($_d9, -9) : '';
$contactDisplayValue = $_d9 !== ''
    ? substr($_d9, 0, 2) . ' ' . substr($_d9, 2, 3) . ' ' . substr($_d9, 5, 4)
    : '';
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

        <div class="container-fluid px-4 py-3 overflow-y-auto" style="height:calc(100vh - 60px);">

            <div class="d-flex justify-content-between align-items-center mb-3">
                <h4 class="fw-bold text-dark mb-0">My Record</h4>
                <button type="button" class="btn btn-sm btn-outline-primary" data-bs-toggle="modal" data-bs-target="#editProfileModal">
                    <i class="fa-solid fa-user-pen me-1"></i>Edit Profile
                </button>
            </div>

            <?php if ($flashSuccess): ?>
                <div class="alert alert-success alert-dismissible fade show" role="alert">
                    <?= htmlspecialchars($flashSuccess) ?>
                    <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                </div>
            <?php endif; ?>
            <?php if ($flashError): ?>
                <div class="alert alert-danger alert-dismissible fade show" role="alert">
                    <?= htmlspecialchars($flashError) ?>
                    <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                </div>
            <?php endif; ?>

            <!-- ── Profile summary card ────────────────────────────────────── -->
            <div class="card border-0 shadow-sm rounded-3 mb-4">
                <div class="card-body d-flex flex-wrap align-items-center gap-4">
                    <div class="profile-img-wrapper" style="width:72px;height:72px;">
                        <?php if ($acct['profile_url']): ?>
                            <img src="<?= htmlspecialchars($acct['profile_url']) ?>" alt=""
                                 class="profile-img" style="width:72px;height:72px;object-fit:cover;border-radius:50%;">
                        <?php else: ?>
                            <div class="profile-img-fallback-bg d-flex align-items-center justify-content-center"
                                 style="width:72px;height:72px;border-radius:50%;background:#f1f3f5;">
                                <i class="fa-solid fa-user-tie fs-3 text-secondary"></i>
                            </div>
                        <?php endif; ?>
                    </div>
                    <div class="flex-grow-1">
                        <div class="fw-bold text-dark fs-5"><?= htmlspecialchars($acct['full_name']) ?></div>
                        <div class="text-muted small font-monospace">
                            <?= htmlspecialchars($patient['linked_record_no'] ?? '—') ?>
                        </div>
                    </div>
                    <div class="row g-3 flex-grow-1" style="min-width:320px;">
                        <div class="col-6 col-md-3">
                            <div class="text-secondary small fw-semibold text-uppercase">Date of Birth</div>
                            <div class="text-dark"><?= htmlspecialchars($acct['birthdate'] !== '' ? $acct['birthdate'] : '—') ?></div>
                        </div>
                        <div class="col-6 col-md-3">
                            <div class="text-secondary small fw-semibold text-uppercase">Age</div>
                            <div class="text-dark"><?= $age > 0 ? $age . ($age === 1 ? ' yr' : ' yrs') : '—' ?></div>
                        </div>
                        <div class="col-6 col-md-3">
                            <div class="text-secondary small fw-semibold text-uppercase">Gender</div>
                            <div class="text-dark"><?= htmlspecialchars($acct['gender'] !== '' ? $acct['gender'] : '—') ?></div>
                        </div>
                        <div class="col-6 col-md-3">
                            <div class="text-secondary small fw-semibold text-uppercase">Contact</div>
                            <div class="text-dark"><?= htmlspecialchars($acct['contact'] !== '' ? $acct['contact'] : '—') ?></div>
                        </div>
                        <div class="col-12 col-md-6">
                            <div class="text-secondary small fw-semibold text-uppercase">Address</div>
                            <div class="text-dark"><?= htmlspecialchars($acct['address'] !== '' ? $acct['address'] : '—') ?></div>
                        </div>
                        <div class="col-12 col-md-6">
                            <div class="text-secondary small fw-semibold text-uppercase">Email</div>
                            <div class="text-dark"><?= htmlspecialchars($acct['email'] !== '' ? $acct['email'] : '—') ?></div>
                        </div>
                    </div>
                </div>
            </div>

            <?php if (!$latest): ?>
                <div class="card border-0 shadow-sm rounded-3">
                    <div class="card-body text-center text-muted py-5">
                        <i class="fa-solid fa-folder-open fa-2x mb-2"></i>
                        <div>No clinical records found yet.</div>
                    </div>
                </div>
            <?php else: ?>

            <!-- ── Current / latest vaccination ───────────────────────────────── -->
            <div class="card border-0 shadow-sm rounded-3 mb-4" id="currentVaccinationCard" data-record-id="<?= htmlspecialchars($latest['id']) ?>">
                <div class="card-body">
                    <div class="d-flex justify-content-between align-items-start flex-wrap gap-2 mb-3 border-bottom pb-2">
                        <h5 class="card-title fw-bold text-dark mb-0">
                            <i class="fa-solid fa-file-medical me-2 text-primary"></i>Current Vaccination
                        </h5>
                        <div class="d-flex align-items-center gap-2">
                            <span class="badge rounded-pill px-2 py-1 <?= $catMap[$latest['exp_category']] ?? 'bg-secondary-subtle text-secondary' ?>">
                                Cat. <?= htmlspecialchars($latest['exp_category']) ?>
                            </span>
                            <span class="badge rounded-pill px-2 py-1 <?= $statusMap[$latest['record_status']] ?? 'bg-secondary-subtle text-secondary' ?>">
                                <?= htmlspecialchars($latest['record_status']) ?>
                            </span>
                            <div class="dropdown">
                                <button class="btn btn-sm btn-outline-primary dropdown-toggle" type="button" data-bs-toggle="dropdown">
                                    <i class="fa-solid fa-file-export me-1"></i>Generate Report
                                </button>
                                <ul class="dropdown-menu dropdown-menu-end">
                                    <li><h6 class="dropdown-header">Current Record</h6></li>
                                    <li><a class="dropdown-item current-report-link" href="#" data-kind="pdf_record"><i class="fa-solid fa-file-pdf text-danger me-2"></i>PDF Report</a></li>
                                    <li><a class="dropdown-item current-report-link" href="#" data-kind="xlsx_record"><i class="fa-solid fa-file-excel text-success me-2"></i>Excel Report</a></li>
                                    <li><hr class="dropdown-divider"></li>
                                    <li><h6 class="dropdown-header">Full Patient History</h6></li>
                                    <li><a class="dropdown-item current-report-link" href="#" data-kind="pdf_patient"><i class="fa-solid fa-file-pdf text-danger me-2"></i>PDF Report</a></li>
                                    <li><a class="dropdown-item current-report-link" href="#" data-kind="xlsx_patient"><i class="fa-solid fa-file-excel text-success me-2"></i>Excel Report</a></li>
                                </ul>
                            </div>
                        </div>
                    </div>

                    <div class="row g-3 small mb-3">
                        <div class="col-6 col-md-3">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Branch</span>
                            <span class="text-dark">
                                <?= htmlspecialchars($latest['initial_branch']) ?>
                                <?php if ($latest['transferred_branch'] !== ''): ?>
                                    → <?= htmlspecialchars($latest['transferred_branch']) ?>
                                <?php endif; ?>
                            </span>
                        </div>
                        <div class="col-6 col-md-3">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Date of Exposure</span>
                            <span class="text-dark"><?= $latest['date_exposure'] !== '' ? htmlspecialchars($latest['date_exposure']) : '—' ?></span>
                        </div>
                        <div class="col-6 col-md-3">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Prophylaxis</span>
                            <span class="text-dark"><?= htmlspecialchars($latest['pro_designation'] !== '' ? $latest['pro_designation'] : '—') ?></span>
                        </div>
                        <div class="col-6 col-md-3">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Animal Status</span>
                            <span class="text-dark"><?= htmlspecialchars($latest['animal_status'] !== '' ? $latest['animal_status'] : '—') ?></span>
                        </div>
                        <div class="col-6 col-md-3">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Type of Exposure</span>
                            <span class="text-dark"><?= htmlspecialchars($latest['type_exposure'] !== '' ? $latest['type_exposure'] : '—') ?></span>
                        </div>
                        <div class="col-6 col-md-3">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Source of Exposure</span>
                            <span class="text-dark"><?= htmlspecialchars($latest['source_exposure'] !== '' ? $latest['source_exposure'] : '—') ?></span>
                        </div>
                        <div class="col-6 col-md-3">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Bite / Scratch Location</span>
                            <span class="text-dark"><?= htmlspecialchars($latest['bite_location'] !== '' ? $latest['bite_location'] : '—') ?></span>
                        </div>
                        <div class="col-6 col-md-3">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Place of Exposure</span>
                            <span class="text-dark"><?= htmlspecialchars($latest['place_exposure'] !== '' ? $latest['place_exposure'] : '—') ?></span>
                        </div>
                        <?php if ($latest['remarks'] !== ''): ?>
                        <div class="col-12">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Clinical Remarks</span>
                            <span class="text-dark"><?= htmlspecialchars($latest['remarks']) ?></span>
                        </div>
                        <?php endif; ?>
                    </div>

                    <?php if ($latest['exp_category'] !== 'I'): ?>
                    <h6 class="text-secondary fw-bold small text-uppercase border-top pt-3 mb-2">
                        <i class="fa-solid fa-syringe me-1"></i>Anti-Rabies Vaccination Track
                    </h6>
                    <div class="row g-2">
                        <?php
                        $doseLabels = $latest['exp_category'] === 'Booster'
                            ? ['Day 0','Day 3']
                            : ['Day 0','Day 3','Day 7','Day 21/28'];
                        foreach ($doseLabels as $label):
                            $d = $latest['doses'][$label] ?? null; ?>
                        <div class="col-6 col-md-3">
                            <div class="border rounded-3 p-2 h-100">
                                <div class="fw-semibold small text-dark"><?= $label ?></div>
                                <?php if ($d && $d['date'] !== ''): ?>
                                    <div class="text-dark small"><?= htmlspecialchars($d['date']) ?></div>
                                    <div class="text-muted" style="font-size:.75rem;">
                                        <?= htmlspecialchars($d['brand'] !== '' ? $d['brand'] : '—') ?>
                                        <?= $d['site'] !== '' ? ' · ' . htmlspecialchars($d['site']) : '' ?>
                                    </div>
                                <?php else: ?>
                                    <div class="text-muted small">Not yet administered</div>
                                <?php endif; ?>
                            </div>
                        </div>
                        <?php endforeach; ?>
                    </div>
                    <?php endif; ?>

                    <?php if ($latest['exp_category'] === 'III' && ($latest['rig_type'] !== '' || $latest['erig_dosage'] !== '')): ?>
                    <h6 class="text-secondary fw-bold small text-uppercase border-top pt-3 mt-3 mb-2">
                        Rabies Immune Globulin (RIG)
                    </h6>
                    <div class="row g-3 small">
                        <div class="col-6 col-md-3">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Type</span>
                            <span class="text-dark"><?= htmlspecialchars($latest['rig_type'] !== '' ? $latest['rig_type'] : '—') ?></span>
                        </div>
                        <div class="col-6 col-md-3">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Dosage</span>
                            <span class="text-dark"><?= htmlspecialchars($latest['erig_dosage'] !== '' ? $latest['erig_dosage'] : '—') ?></span>
                        </div>
                        <div class="col-6 col-md-3">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Wound Infiltration</span>
                            <span class="text-dark"><?= $latest['wound_infilt'] ? 'Yes' : 'No' ?></span>
                        </div>
                        <div class="col-6 col-md-3">
                            <span class="text-secondary fw-semibold text-uppercase d-block">Weight-based</span>
                            <span class="text-dark"><?= $latest['weight_based'] ? 'Yes' : 'No' ?></span>
                        </div>
                    </div>
                    <?php endif; ?>
                </div>
            </div>

            <!-- ── History ──────────────────────────────────────────────────── -->
            <?php if (count($vaccinations) > 1): ?>
            <div class="card border-0 shadow-sm rounded-3">
                <div class="card-body">
                    <h5 class="card-title fw-bold text-dark mb-3 border-bottom pb-2">
                        <i class="fa-solid fa-clock-rotate-left me-2"></i>Previous Vaccinations
                        <span class="badge bg-secondary ms-1"><?= count($vaccinations) - 1 ?></span>
                    </h5>
                    <?php foreach (array_slice($vaccinations, 1) as $idx => $ep): ?>
                    <div class="vaccination-card"
                         data-bs-toggle="modal" data-bs-target="#vaccinationDetailModal"
                         data-vaccination='<?= htmlspecialchars(json_encode($ep, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP), ENT_QUOTES) ?>'
                         style="cursor:pointer;">
                        <div class="d-flex justify-content-between align-items-start mb-1">
                            <span class="fw-semibold text-dark small">Vaccination of <?= htmlspecialchars($ep['date_exposure'] !== '' ? $ep['date_exposure'] : 'unknown date') ?></span>
                            <div class="d-flex gap-1">
                                <span class="badge rounded-pill px-2 py-1 <?= $catMap[$ep['exp_category']] ?? 'bg-secondary-subtle text-secondary' ?>">
                                    Cat. <?= htmlspecialchars($ep['exp_category']) ?>
                                </span>
                                <span class="badge rounded-pill px-2 py-1 <?= $statusMap[$ep['record_status']] ?? 'bg-secondary-subtle text-secondary' ?>">
                                    <?= htmlspecialchars($ep['record_status']) ?>
                                </span>
                            </div>
                        </div>
                        <div class="text-muted small">
                            <i class="fa-solid fa-syringe me-1"></i>Last Dose: <?= htmlspecialchars($ep['last_dose']) ?>
                            &nbsp;·&nbsp;
                            <i class="fa-solid fa-location-dot me-1"></i><?= htmlspecialchars($ep['initial_branch']) ?>
                        </div>
                        <?php if ($ep['type_exposure'] !== ''): ?>
                        <div class="text-muted small mt-1">
                            <i class="fa-solid fa-paw me-1"></i><?= htmlspecialchars($ep['type_exposure']) ?>
                            <?= $ep['source_exposure'] !== '' ? ' — ' . htmlspecialchars($ep['source_exposure']) : '' ?>
                        </div>
                        <?php endif; ?>
                        <div class="text-primary small mt-1"><i class="fa-solid fa-arrow-up-right-from-square me-1"></i>Click to view full record</div>
                    </div>
                    <?php endforeach; ?>
                </div>
            </div>
            <?php endif; ?>

            <?php endif; ?>

        </div><!-- /container-fluid -->
    </div><!-- /main-wrapper -->

    <!-- ════════════════════════════════════════════════════════════════════════
         VACCINATION DETAIL MODAL — filled client-side from data-vaccination JSON
         (no AJAX needed; all of this patient's own data is already decrypted
         server-side and safe to embed in the page for them to view.)
    ═══════════════════════════════════════════════════════════════════════════ -->
    <div class="modal fade" id="editProfileModal" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content border-0 shadow rounded-4">
                <form method="POST" action="patient_my_record.php" autocomplete="off">
                    <input type="hidden" name="action" value="update_my_profile">
                    <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf_profile']) ?>">

                    <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                        <h5 class="modal-title fw-bold text-dark">
                            <i class="fa-solid fa-user-pen me-2 text-primary"></i>Edit Profile
                        </h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>

                    <div class="modal-body px-4 py-3">
                        <div class="mb-3">
                            <label class="form-label small fw-semibold text-secondary">Full Name</label>
                            <input type="text" class="form-control" value="<?= htmlspecialchars($acct['full_name']) ?>" disabled>
                            <div class="form-text">To change your name, please contact your branch.</div>
                        </div>
                        <div class="row g-3">
                            <div class="col-12">
                                <label class="form-label small fw-semibold text-secondary" for="ep_contact_display">Contact Number</label>
                                <div class="input-group">
                                    <span class="input-group-text bg-light fw-medium text-dark" style="letter-spacing:.03em;">+63 9</span>
                                    <input type="text" class="form-control" id="ep_contact_display"
                                        placeholder="XX XXX XXXX" maxlength="11"
                                        inputmode="numeric" autocomplete="off" required
                                        value="<?= htmlspecialchars($contactDisplayValue) ?>">
                                </div>
                                <div id="ep_contactError" class="text-danger small mt-1" style="display:none;">Contact number is required (9 digits).</div>
                                <input type="hidden" id="ep_contact" name="contact" value="">
                            </div>
                            <div class="col-12">
                                <label class="form-label small fw-semibold text-secondary" for="ep_email">Email Address</label>
                                <input type="email" class="form-control" id="ep_email" name="email" required
                                    maxlength="254" value="<?= htmlspecialchars($acct['email']) ?>">
                            </div>
                            <div class="col-12">
                                <label class="form-label small fw-semibold text-secondary" for="ep_address">Address</label>
                                <textarea class="form-control" id="ep_address" name="address" rows="2" required
                                    maxlength="255"><?= htmlspecialchars($acct['address']) ?></textarea>
                            </div>
                        </div>
                    </div>

                    <div class="modal-footer border-top-0 px-4 pb-4 pt-0 gap-2">
                        <button type="button" class="btn btn-secondary rounded-3 px-4" data-bs-dismiss="modal">Cancel</button>
                        <button type="submit" class="btn btn-primary rounded-3 px-4">
                            <i class="fa-solid fa-floppy-disk me-1"></i>Save Changes
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>


    <div class="modal fade" id="vaccinationDetailModal" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered modal-lg">
            <div class="modal-content border-0 shadow rounded-4">
                <div class="modal-header bg-light border-bottom-0 py-3 px-4 rounded-top-4">
                    <h5 class="modal-title fw-bold text-dark">
                        <i class="fa-solid fa-file-waveform me-2 text-primary"></i>Vaccination Details
                    </h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body px-4 py-3" id="vaccinationDetailBody">—</div>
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

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
    <script>
    document.addEventListener('DOMContentLoaded', function () {
        const REPORT_URL = '../admin/report_handler.php';

        // ── Edit Profile: contact number (+63 9 XX XXX XXXX) ─────────────────────
        (function () {
            const display = document.getElementById('ep_contact_display');
            const hidden  = document.getElementById('ep_contact');
            const errEl   = document.getElementById('ep_contactError');
            if (!display || !hidden) return;

            let touched = false;

            function fmt(digits) {
                let out = '';
                for (let i = 0; i < digits.length; i++) {
                    if (i === 2 || i === 5) out += ' ';
                    out += digits[i];
                }
                return out;
            }

            function sync() {
                const digits   = display.value.replace(/\D/g, '').slice(0, 9);
                const complete = digits.length === 9;

                hidden.value = complete
                    ? '+63 9' + digits.slice(0, 2) + ' ' + digits.slice(2, 5) + ' ' + digits.slice(5)
                    : '';
                display.setCustomValidity(complete ? '' : 'Incomplete contact number');

                if (!touched) return;
                display.classList.toggle('is-invalid', !complete);
                errEl.style.display = complete ? 'none' : '';
                errEl.textContent = digits.length === 0
                    ? 'Contact number is required (9 digits).'
                    : `Contact number is required (9 digits) — ${digits.length}/9 entered.`;
            }

            display.addEventListener('input', function () {
                touched = true;
                const pos    = this.selectionStart;
                const before = this.value.slice(0, pos).replace(/\D/g, '').length;
                this.value   = fmt(this.value.replace(/\D/g, '').slice(0, 9));

                let seen = 0, newPos = this.value.length;
                if (before === 0) newPos = 0;
                for (let i = 0; i < this.value.length && before > 0; i++) {
                    if (/\d/.test(this.value[i])) seen++;
                    if (seen === before) { newPos = i + 1; break; }
                }
                this.setSelectionRange(newPos, newPos);
                    sync();
            });

            display.addEventListener('keydown', function (e) {
                const ok = ['Backspace','Delete','ArrowLeft','ArrowRight','Tab','Home','End'];
                if (!ok.includes(e.key) && !e.ctrlKey && !e.metaKey && !/^\d$/.test(e.key)) e.preventDefault();
            });

            display.addEventListener('paste', function (e) {
                e.preventDefault();
                touched = true;
                const pasted = (e.clipboardData || window.clipboardData).getData('text');
                const digits = pasted.replace(/^\s*(\+?63\s*9|09|9)/, '').replace(/\D/g, '').slice(0, 9);
                this.value = fmt(digits);
                sync();
            });

            display.addEventListener('blur', function () { touched = true; sync(); });

            // Block submit if incomplete; re-sync when the modal opens
            display.closest('form').addEventListener('submit', function (e) {
                touched = true;
                sync();
                if (hidden.value === '') {
                    e.preventDefault();
                    display.focus();
                }
            });
            document.getElementById('editProfileModal')?.addEventListener('show.bs.modal', function () {
                touched = false;
                errEl.style.display = 'none';
                display.classList.remove('is-invalid');
                sync();
            });

            sync(); // populate the hidden field from the prefilled value
        })();

        // "Current Vaccination" card — Generate Report dropdown
        document.querySelectorAll('.current-report-link').forEach(function (link) {
            link.addEventListener('click', function (e) {
                e.preventDefault();
                const card = document.getElementById('currentVaccinationCard');
                const rid  = card ? card.dataset.recordId : '';
                if (!rid) return;
                window.location.href = REPORT_URL + '?action=' + this.dataset.kind + '&record_id=' + encodeURIComponent(rid);
            });
        });

        // Vaccination Detail modal (history entries) — Generate Report dropdown
        document.querySelectorAll('.vd-report-link').forEach(function (link) {
            link.addEventListener('click', function (e) {
                e.preventDefault();
                const rid = document.getElementById('vaccinationDetailModal').dataset.recordId;
                if (!rid) return;
                window.location.href = REPORT_URL + '?action=' + this.dataset.kind + '&record_id=' + encodeURIComponent(rid);
            });
        });
        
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

        const modalEl = document.getElementById('vaccinationDetailModal');
        if (!modalEl) return;

        modalEl.addEventListener('show.bs.modal', function (event) {
            const trigger = event.relatedTarget;
            const bodyEl  = document.getElementById('vaccinationDetailBody');
            if (!trigger) return;

            let d;
            try {
                d = JSON.parse(trigger.getAttribute('data-vaccination'));
            } catch (e) {
                bodyEl.innerHTML = '<p class="text-danger small mb-0">Could not load this record.</p>';
                return;
            }
            modalEl.dataset.recordId = d.id || '';

            const catCls  = catMap[d.exp_category]     || 'bg-secondary-subtle text-secondary';
            const statCls = statusMap[d.record_status]  || 'bg-secondary-subtle text-secondary';

            const doseLine = (label) => {
                const dose = (d.doses || {})[label];
                if (!dose || !dose.date) return '';
                return `<div class="d-flex justify-content-between border-bottom py-1 small">
                            <span class="text-muted">${label}</span>
                            <span class="text-dark">${dose.date}${dose.brand ? ' — ' + dose.brand : ''}${dose.site ? ' (' + dose.site + ')' : ''}</span>
                        </div>`;
            };

            let doseHtml = '';
            if (d.exp_category !== 'I') {
                const doseLabels = d.exp_category === 'Booster'
                    ? ['Day 0','Day 3']
                    : ['Day 0','Day 3','Day 7','Day 21/28'];
                doseHtml = doseLabels.map(doseLine).join('');
            }

            const doseSectionHtml = d.exp_category === 'I'
                ? ''
                : `<h6 class="text-secondary fw-bold small text-uppercase border-top pt-2 mb-2">Vaccination Doses</h6>
                   ${doseHtml || '<div class="text-muted small">No doses recorded.</div>'}`;

            bodyEl.innerHTML = `
                <div class="d-flex justify-content-between align-items-start mb-3">
                    <div class="fw-bold text-dark fs-6">Patient No. <span class="font-monospace">${d.patient_no || '—'}</span></div>
                    <div class="d-flex gap-1">
                        <span class="badge rounded-pill px-2 py-1 ${catCls}">Cat. ${d.exp_category}</span>
                        <span class="badge rounded-pill px-2 py-1 ${statCls}">${d.record_status}</span>
                    </div>
                </div>
                <div class="row g-2 small mb-3">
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
                ${doseSectionHtml}
            `;
        });
    });
    </script>

    <style>
        .badge-ongoing    { background-color:#fff3cd; color:#856404; border:1px solid #ffc107; }
        .badge-completed  { background-color:#d1e7dd; color:#0f5132; border:1px solid #198754; }
        .badge-incomplete { background-color:#f8d7da; color:#842029; border:1px solid #dc3545; }

        .badge-cat-i       { background-color:#e2e3e5; color:#41464b; border:1px solid #adb5bd; }
        .badge-cat-ii      { background-color:#cff4fc; color:#055160; border:1px solid #0dcaf0; }
        .badge-cat-iii     { background-color:#f8d7da; color:#842029; border:1px solid #dc3545; }
        .badge-cat-booster { background-color:#e8d5f5; color:#6f2da8; border:1px solid #9b59b6; }

        .vaccination-card {
            border:1px solid #e9ecef;
            border-radius:.5rem;
            padding:.75rem 1rem;
            margin-bottom:.6rem;
            background:#fff;
            transition: box-shadow .15s;
        }
        .vaccination-card:hover { box-shadow:0 2px 8px rgba(0,0,0,.08); }
    </style>
</body>
</html>