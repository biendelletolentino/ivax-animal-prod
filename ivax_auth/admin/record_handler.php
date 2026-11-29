<?php
// admin/record_handler.php
// Handles: save_record | update_record | delete_record | lookup_patient | get_record (AJAX)
// All sensitive PII fields encrypted with AES-256-GCM via Encryption class.
// Blind indexes (HMAC-SHA-256) used for searchable fields.

declare(strict_types=1);

require_once __DIR__ . '/../auth/guard.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/blind_index.php';

require_once __DIR__ . '/../config/mailer.php';
require_once __DIR__ . '/../config/email_templates.php';

$role = $_SESSION['role'] ?? '';

// Admin = insert/edit/delete. Staff = insert/edit only. SuperAdmin (special Admin id) = everything.
if (!in_array($role, ['Admin', 'Staff'], true)) {
    http_response_code(403);
    exit(json_encode(['error' => 'Forbidden']));
}

const SUPER_ADMIN_ID = 'S-ADMIN-2022-2026-1011';
$is_super_admin = ($_SESSION['user_id'] === SUPER_ADMIN_ID);
$is_staff       = ($role === 'Staff'); // Staff role can never be the super admin id, but this stays explicit
$caller_branch  = $is_super_admin ? '' : ($_SESSION['branch'] ?? '');

// Staff lives in a different folder than Admin — redirect each role back to its own page
$redirect_base = $is_staff ? '../staff/staff_patient_record.php' : 'admin_patient_record.php';

$db     = getDBConnection();

$action = $_POST['action'] ?? ($_GET['action'] ?? '');



function normalizeName(string $n): string {
    return trim((string)preg_replace('/\s+/u', ' ', $n));
}
function validFullName(string $n): bool {
    $len = mb_strlen($n);
    if ($len < 3 || $len > 100) return false;
    return (bool)preg_match(
        "/^\p{L}[\p{L}\p{M}.'’-]*(?: \p{L}[\p{L}\p{M}.'’,-]*)+$/u", $n
    );
}

function loadPatientProfile(mysqli $db, string $patient_no): ?array {
    $stmt = $db->prepare(
        "SELECT patient_no, patient_name, dob, gender, contact, address, email,
                initial_branch, transferred_branch
         FROM patient_record WHERE patient_no = ?
         ORDER BY created_at DESC LIMIT 1"
    );
    $stmt->bind_param('s', $patient_no);
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    $stmt->close();
    if (!$row) return null;

    $profile = [
        'patient_no'         => $row['patient_no'],
        'patient_name'       => Encryption::decrypt($row['patient_name']),
        'dob'                => Encryption::decrypt($row['dob']),
        'gender'             => $row['gender']  ? Encryption::decrypt($row['gender'])  : '',
        'contact'            => $row['contact'] ? Encryption::decrypt($row['contact']) : '',
        'address'            => $row['address'] ? Encryption::decrypt($row['address']) : '',
        'email'              => $row['email']   ? Encryption::decrypt($row['email'])   : '',
        'initial_branch'     => $row['initial_branch'] ? Encryption::decrypt($row['initial_branch']) : '',
        'transferred_branch' => $row['transferred_branch'] ? Encryption::decrypt($row['transferred_branch']) : '',
    ];

    $hstmt = $db->prepare(
        "SELECT id, patient_no, record_status, exp_category, date_exposure,
                initial_branch, created_at, pro_designation, type_exposure, source_exposure
         FROM patient_record WHERE patient_no = ? ORDER BY created_at DESC"
    );
    $hstmt->bind_param('s', $patient_no);
    $hstmt->execute();
    $histRows = $hstmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $hstmt->close();

    foreach ($histRows as &$ep) {
        $rid = $ep['id'];
        $ep['record_status']   = Encryption::decrypt($ep['record_status']);
        $ep['exp_category']    = Encryption::decrypt($ep['exp_category']);
        $ep['pro_designation'] = Encryption::decrypt($ep['pro_designation']);
        $ep['initial_branch']  = Encryption::decrypt($ep['initial_branch']);
        $ep['date_exposure']   = $ep['date_exposure']   ? Encryption::decrypt($ep['date_exposure'])   : '';
        $ep['type_exposure']   = $ep['type_exposure']   ? Encryption::decrypt($ep['type_exposure'])   : '';
        $ep['source_exposure'] = $ep['source_exposure'] ? Encryption::decrypt($ep['source_exposure']) : '';

        $d = $db->prepare(
            "SELECT dose_label FROM vaccination_doses
             WHERE record_id = ? AND dose_date IS NOT NULL
             ORDER BY dose_date DESC LIMIT 1"
        );
        $d->bind_param('s', $rid);
        $d->execute();
        $last = $d->get_result()->fetch_assoc();
        $d->close();
        $ep['last_dose'] = $last ? $last['dose_label'] : '—';
    }
    unset($ep);

    $profile['history'] = $histRows;
    return $profile;
}

// ── UUID generator ────────────────────────────────────────────────────────────
function makeUUID(): string {
    return sprintf(
        '%04x%04x-%04x-%04x-%04x-%04x%04x%04x',
        random_int(0, 0xffff), random_int(0, 0xffff),
        random_int(0, 0xffff),
        random_int(0, 0x0fff) | 0x4000,
        random_int(0, 0x3fff) | 0x8000,
        random_int(0, 0xffff), random_int(0, 0xffff), random_int(0, 0xffff)
    );
}

// ── Random patient number ─────────────────────────────────────────────────────
// Format: P-XXXX-XXXX-XXXX  (random, collision-checked)
function mintPatientNo(mysqli $db): string {
    do {
        $p1  = str_pad((string) random_int(1000, 9999), 4, '0', STR_PAD_LEFT);
        $p2  = str_pad((string) random_int(1000, 9999), 4, '0', STR_PAD_LEFT);
        $p3  = str_pad((string) random_int(1000, 9999), 4, '0', STR_PAD_LEFT);
        $no  = "P-$p1-$p2-$p3";

        $chk = $db->prepare("SELECT 1 FROM patient_record WHERE patient_no = ? LIMIT 1");
        $chk->bind_param('s', $no);
        $chk->execute();
        $chk->store_result();
        $exists = $chk->num_rows > 0;
        $chk->close();
    } while ($exists);

    return $no;
}

// ── Random patient portal account ID ──────────────────────────────────────────
function mintPatientAccountId(mysqli $db): string {
    do {
        $id = 'PT-' . str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);

        $chk = $db->prepare("SELECT 1 FROM patient WHERE patient_id = ? LIMIT 1");
        $chk->bind_param('s', $id);
        $chk->execute();
        $chk->store_result();
        $exists = $chk->num_rows > 0;
        $chk->close();
    } while ($exists);

    return $id;
}

// ── Adjust ARV stock for a branch/brand by a signed delta ────────────────
// Positive delta = add back to stock (e.g. reversing a dose on edit/delete).
// Negative delta = deduct from stock (e.g. administering a dose).
// Never lets stock go below zero, and safely creates the row if it doesn't
// exist yet (a branch with no prior arv_stocks row starts effectively at 0).
function adjustStock(mysqli $db, string $branch, string $brand, int $delta): void {
    if ($branch === '' || $brand === '' || $delta === 0) return;

    $bIdx = BlindIndex::of($branch, 'branch_name');
    $bEnc = Encryption::encrypt($branch);
    $initial = max($delta, 0); // if the row doesn't exist yet, never insert negative stock

    $stmt = $db->prepare("
        INSERT INTO arv_stocks (id, branch_name, branch_name_idx, brand_name, quantity)
        VALUES (UUID(), ?, ?, ?, ?)
        ON DUPLICATE KEY UPDATE quantity = GREATEST(quantity + ?, 0)
    ");
    $stmt->bind_param('sssii', $bEnc, $bIdx, $brand, $initial, $delta);
    $stmt->execute();
    $stmt->close();
}

// ── Deduct stock for every dose that has both a brand and an administering
// site ("site" is the branch where the dose was actually given).
function deductDoseStock(mysqli $db, array $doses): void {
    foreach ($doses as $dose) {
        if ($dose['date'] === '' || $dose['brand'] === '' || $dose['site'] === '') continue;
        $qty = max(0, (int)($dose['qty'] ?? 1));
        if ($qty === 0) continue;
        adjustStock($db, $dose['site'], $dose['brand'], -$qty);
    }
}

// ── Restore stock previously deducted for a record's existing doses ──────
// Reads the doses as currently stored (decrypting site/brand) before they
// get replaced, so an edit doesn't double-deduct or leak stock.
function restoreExistingDoseStock(mysqli $db, string $record_id): void {
    $stmt = $db->prepare(
        "SELECT dose_site, dose_brand, dose_qty, dose_date
         FROM vaccination_doses WHERE record_id = ?"
    );
    $stmt->bind_param('s', $record_id);
    $stmt->execute();
    $rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $stmt->close();

    foreach ($rows as $row) {
        if ($row['dose_date'] === null || !$row['dose_site'] || !$row['dose_brand']) continue;
        $site  = Encryption::decrypt($row['dose_site']);
        $brand = Encryption::decrypt($row['dose_brand']);
        $qty   = (int)($row['dose_qty'] ?? 1);
        if ($site === '' || $brand === '' || $qty === 0) continue;
        adjustStock($db, $site, $brand, $qty); // add back
    }
}

// ── Safe redirect helper ──────────────────────────────────────────────────────
// Uses PHP session flash messages — keeps the URL clean and avoids
// XAMPP/Apache 404s caused by encoded special chars in query strings.
function safeRedirect(string $base, array $params): never {
    // Session is already started by config/session.php (via auth/guard.php)
    if (isset($params['success'])) $_SESSION['flash_success'] = $params['success'];
    if (isset($params['error']))   $_SESSION['flash_error']   = $params['error'];

    // Preserve safe filter params (no user content) in the URL
    $safe = [];
    foreach (['branch', 'status', 'category', 'q', 'page', 'trans_branch'] as $k) {
        if (isset($params[$k]) && $params[$k] !== '') $safe[$k] = $params[$k];
    }
    $qs = $safe ? '?' . http_build_query($safe) : '';
    header("Location: {$base}{$qs}");
    exit;
}

// ══════════════════════════════════════════════════════════════════════════════
// ACTION: lookup_patient  (AJAX GET)
// Returns existing patient data if a matching name blind-index is found.
// ══════════════════════════════════════════════════════════════════════════════
if ($action === 'generate_patient_no' && $_SERVER['REQUEST_METHOD'] === 'GET') {
    header('Content-Type: application/json');
    echo json_encode(['patient_no' => mintPatientNo($db)]);
    exit;
}

if ($action === 'lookup_patient' && $_SERVER['REQUEST_METHOD'] === 'GET') {
    header('Content-Type: application/json');

    // Exact patient (used by the View modal's history tab)
    $pno = trim($_GET['patient_no'] ?? '');
    if ($pno !== '') {
        $p = loadPatientProfile($db, $pno);
        echo json_encode($p ? ['found' => true] + $p : ['found' => false]);
        exit;
    }

    // By name: may return several different people
    $name = normalizeName($_GET['name'] ?? '');
    if ($name === '') { echo json_encode(['found' => false]); exit; }

    $nameIdx = BlindIndex::of($name, 'full_name');
    $stmt = $db->prepare(
        "SELECT patient_no FROM patient_record
         WHERE patient_name_idx = ?
         GROUP BY patient_no
         ORDER BY MAX(created_at) DESC
         LIMIT 10"
    );
    $stmt->bind_param('s', $nameIdx);
    $stmt->execute();
    $nos = array_column($stmt->get_result()->fetch_all(MYSQLI_ASSOC), 'patient_no');
    $stmt->close();

    $matches = [];
    foreach ($nos as $no) {
        $p = loadPatientProfile($db, $no);
        if ($p) $matches[] = $p;
    }
    echo json_encode(['found' => count($matches) > 0, 'matches' => $matches]);
    exit;
}

// ══════════════════════════════════════════════════════════════════════════════
// ACTION: get_record  (AJAX GET)
// Returns full decrypted record + doses for the edit modal.
// ══════════════════════════════════════════════════════════════════════════════
if ($action === 'get_record' && $_SERVER['REQUEST_METHOD'] === 'GET') {
    header('Content-Type: application/json');

    $record_id = trim($_GET['record_id'] ?? '');
    if ($record_id === '') {
        echo json_encode(['error' => 'Missing record_id']);
        exit;
    }

    // Branch scope guard
    $sql = "SELECT * FROM patient_record WHERE id = ? LIMIT 1";
    $stmt = $db->prepare($sql);
    $stmt->bind_param('s', $record_id);
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    $stmt->close();

    if (!$row) {
        echo json_encode(['error' => 'Not found']);
        exit;
    }

    if (!$is_super_admin) {
        $callerBranchIdx = BlindIndex::of($caller_branch, 'branch_scope');
        $callerTransIdx  = BlindIndex::of($caller_branch, 'transferred_branch');
        $matchesBranch   = ($row['branch_scope_idx'] === $callerBranchIdx);
        $matchesTrans    = ($row['transferred_branch_idx'] !== null
                            && $row['transferred_branch_idx'] === $callerTransIdx);

        if (!$matchesBranch && !$matchesTrans) {
            echo json_encode(['error' => 'Permission denied. Not within the branch scope.']);
            exit;
        }
    }

    // Decrypt all encrypted fields
    $out = [
        'id'                  => $row['id'],
        'patient_no'          => $row['patient_no'],
        'patient_name'        => Encryption::decrypt($row['patient_name']),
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
        'wound_infilt'        => (bool)$row['wound_infilt'],
        'weight_based'        => (bool)$row['weight_based'],
        'erig_dosage'         => $row['erig_dosage'] ? Encryption::decrypt($row['erig_dosage']) : '',
        'rig_administered_by' => $row['rig_administered_by'] ? Encryption::decrypt($row['rig_administered_by']) : '',
        'record_status'       => Encryption::decrypt($row['record_status']),
        'animal_status'       => $row['animal_status'] ? Encryption::decrypt($row['animal_status']) : '',
        'remarks'             => $row['remarks'] ? Encryption::decrypt($row['remarks']) : '',
    ];

    // Fetch doses

    $dstmt = $db->prepare(
        "SELECT dose_label, dose_date, dose_site, dose_brand, dose_qty
        FROM   vaccination_doses
        WHERE  record_id = ?
        ORDER BY FIELD(dose_label,'Day 0','Day 3','Day 7','Day 21/28')"
    );
    $dstmt->bind_param('s', $record_id);
    $dstmt->execute();
    $doses = $dstmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $dstmt->close();

    $doseMap = [];
    foreach ($doses as $d) {
        $doseMap[$d['dose_label']] = [
            'date'  => $d['dose_date']  ?? '',
            'site'  => $d['dose_site']  ? Encryption::decrypt($d['dose_site'])  : '',
            'brand' => $d['dose_brand'] ? Encryption::decrypt($d['dose_brand']) : '',
            'qty'   => $d['dose_qty'] !== null ? (int)$d['dose_qty'] : 1,
        ];
    }
    $out['doses'] = $doseMap;

    echo json_encode($out);
    exit;
}

// ══════════════════════════════════════════════════════════════════════════════
// ACTION: save_record  (POST — new record)
// ══════════════════════════════════════════════════════════════════════════════
if ($action === 'save_record' && $_SERVER['REQUEST_METHOD'] === 'POST') {

    $patient_no    = trim($_POST['patient_no']    ?? '');
    // $patient_name  = trim($_POST['patient_name']  ?? '');
    $patient_name = normalizeName($_POST['patient_name'] ?? '');
    $dob           = trim($_POST['dob']           ?? '');
    $gender        = trim($_POST['gender']        ?? '');
    $contact_raw   = trim($_POST['contact']       ?? '');
    $address       = trim($_POST['address']       ?? '');
    $email         = trim($_POST['email']         ?? '');

    $initial_branch     = trim($_POST['initial_branch']     ?? '');
    $transferred_branch = trim($_POST['transferred_branch'] ?? '');

    $date_exposure   = trim($_POST['date_exposure']   ?? '');
    $place_exposure  = trim($_POST['place_exposure']  ?? '');
    $type_exposure   = trim($_POST['type_exposure']   ?? '');
    $source_exposure = trim($_POST['source_exposure'] ?? '');
    $bite_location   = trim($_POST['bite_location']   ?? '');
    $exp_category    = trim($_POST['expCategory']     ?? '');
    $pro_designation = trim($_POST['proDesignation']  ?? '');

    $last_arv_date  = trim($_POST['last_arv_date']  ?? '');
    $prev_arv_brand = trim($_POST['prev_arv_brand'] ?? '');

    $tig_date = trim($_POST['tig_date'] ?? '');
    $tig_site = trim($_POST['tig_site'] ?? '');
    $tig_type = trim($_POST['tig_type'] ?? '');

    $rig_type            = trim($_POST['rigType']            ?? '');
    $wound_infilt        = isset($_POST['wound_infilt']) ? 1 : 0;
    $weight_based        = isset($_POST['weight_based']) ? 1 : 0;
    $erig_dosage         = trim($_POST['erig_dosage']        ?? '');
    $rig_administered_by = trim($_POST['rig_administered_by'] ?? '');

    $record_status = trim($_POST['record_status'] ?? 'Ongoing');
    $animal_status = trim($_POST['animal_status'] ?? '');
    $remarks       = trim($_POST['remarks']       ?? '');

    $doses = [
        ['label' => 'Day 0',     'date' => trim($_POST['dose_day0_date']  ?? ''), 'site' => trim($_POST['dose_day0_site']  ?? ''), 'brand' => trim($_POST['dose_day0_brand']  ?? ''), 'qty' => max(0, (int)($_POST['dose_day0_qty']  ?? 0))],
        ['label' => 'Day 3',     'date' => trim($_POST['dose_day3_date']  ?? ''), 'site' => trim($_POST['dose_day3_site']  ?? ''), 'brand' => trim($_POST['dose_day3_brand']  ?? ''), 'qty' => max(0, (int)($_POST['dose_day3_qty']  ?? 0))],
        ['label' => 'Day 7',     'date' => trim($_POST['dose_day7_date']  ?? ''), 'site' => trim($_POST['dose_day7_site']  ?? ''), 'brand' => trim($_POST['dose_day7_brand']  ?? ''), 'qty' => max(0, (int)($_POST['dose_day7_qty']  ?? 0))],
        ['label' => 'Day 21/28', 'date' => trim($_POST['dose_day21_date'] ?? ''), 'site' => trim($_POST['dose_day21_site'] ?? ''), 'brand' => trim($_POST['dose_day21_brand'] ?? ''), 'qty' => max(0, (int)($_POST['dose_day21_qty'] ?? 0))],
    ];

    // if ($patient_name === '' || $dob === '' || $initial_branch === '' ||
    //     !in_array($exp_category,    ['I','II','III','Booster'], true) ||
    //     !in_array($pro_designation, ['PEP','PREP','Booster'],   true)) {
    //     safeRedirect('admin_patient_record.php', ['error' => 'Please fill in all required fields.']);
    // }

    $missing_rig = ($exp_category === 'III') &&
        ($rig_type === '' || $erig_dosage === '' || $rig_administered_by === '');

    $missing_booster = ($exp_category === 'Booster') &&
        ($last_arv_date === '' || $prev_arv_brand === '');

    if ($patient_name === '' || $dob === '' || $gender === '' ||
        $contact_raw === '' || $address === '' || $email === '' ||
        $initial_branch === '' ||
        $date_exposure === '' || $place_exposure === '' || $type_exposure === '' ||
        $source_exposure === '' || $bite_location === '' ||
        $tig_date === '' || $tig_site === '' || $tig_type === '' ||
        $missing_rig || $missing_booster ||
        !validFullName($patient_name) ||
        !in_array($exp_category,    ['I','II','III','Booster'], true) ||
        !in_array($pro_designation, ['PEP','PREP','Booster'],   true)) {
        safeRedirect($redirect_base, [
            'error' => 'Please fill in all required fields, including Patient Information, History of Biting Incident, Exposure Category, Prophylaxis Designation, and Co-Administered Biologics.',
        ]);
    }

        // Resolve patient_no — also flag whether this is a brand-new patient
    // (no prior patient_record under this name), which decides whether we
    // mint a patient portal account below.

    // if ($patient_no === '') {
    //     $nameIdx = BlindIndex::of($patient_name, 'full_name');
    //     $chk = $db->prepare("SELECT patient_no FROM patient_record WHERE patient_name_idx = ? LIMIT 1");
    //     $chk->bind_param('s', $nameIdx);
    //     $chk->execute();
    //     $chkRow = $chk->get_result()->fetch_assoc();
    //     $chk->close();
    //     $is_new_patient = ($chkRow === null);
    //     $patient_no = $chkRow['patient_no'] ?? mintPatientNo($db);
    // } else {
    //     $is_new_patient = false; // came from the front-end "returning patient" lookup
    // }

    $nameIdx = BlindIndex::of($patient_name, 'full_name');

    if ($patient_no !== '' && !preg_match('/^P-\d{4}-\d{4}-\d{4}$/', $patient_no)) {
        safeRedirect($redirect_base, ['error' => 'Invalid patient number.']);
    }

    $is_new_patient = true;
    if ($patient_no !== '') {
        $chk = $db->prepare("SELECT patient_name_idx FROM patient_record WHERE patient_no = ? LIMIT 1");
        $chk->bind_param('s', $patient_no);
        $chk->execute();
        $chkRow = $chk->get_result()->fetch_assoc();
        $chk->close();

        if ($chkRow) {
            // Number is already in use: it must belong to this same patient.
            if (!hash_equals((string)$chkRow['patient_name_idx'], (string)$nameIdx)) {
                safeRedirect($redirect_base, ['error' => 'That patient number belongs to a different patient.']);
            }
            $is_new_patient = false;
        }
        // else: a pre-generated number not yet used, so this is a brand-new patient
    } else {
        $patient_no = mintPatientNo($db);
    }

    $patientNoIdx = BlindIndex::of($patient_no,   'patient_no');
    $contactIdx   = $contact_raw !== '' ? BlindIndex::of($contact_raw, 'contact') : null;

// ── Resolve branch_scope FIRST (needed by blind index + encrypt below) ────
    $created_by   = $_SESSION['username'] ?? 'unknown';
    $branch_scope = $is_super_admin ? $initial_branch : $caller_branch;
    $uuid         = makeUUID();

    // ── Blind indexes for filterable/searchable encrypted fields ──────────────
    $genderIdx         = BlindIndex::of($gender,         'gender');
    $initialBranchIdx  = BlindIndex::of($initial_branch, 'initial_branch');
    $transferredBranchIdx = $transferred_branch !== '' ? BlindIndex::of($transferred_branch, 'transferred_branch') : null;
    $expCategoryIdx    = BlindIndex::of($exp_category,   'exp_category');
    $proDesignationIdx = BlindIndex::of($pro_designation,'pro_designation');
    $recordStatusIdx   = BlindIndex::of($record_status,  'record_status');
    $branchScopeIdx    = BlindIndex::of($branch_scope,   'branch_scope');
    $dateExposureIdx   = $date_exposure !== '' ? BlindIndex::of($date_exposure, 'date_exposure') : null;

    // ── Encrypt all PII + previously-plain fields ─────────────────────────────
    $enc_name         = Encryption::encrypt($patient_name);
    $enc_dob          = Encryption::encrypt($dob);
    $enc_gender       = Encryption::encrypt($gender);
    $enc_contact      = $contact_raw !== '' ? Encryption::encrypt($contact_raw) : null;
    $enc_address      = $address !== '' ? Encryption::encrypt($address) : null;
    $enc_email        = $email !== '' ? Encryption::encrypt($email) : null;
    $enc_init_branch  = Encryption::encrypt($initial_branch);
    $enc_trans_br     = $transferred_branch !== '' ? Encryption::encrypt($transferred_branch) : null;
    $enc_date_exp     = $date_exposure !== '' ? Encryption::encrypt($date_exposure) : null;
    $enc_place_exp    = $place_exposure  !== '' ? Encryption::encrypt($place_exposure)  : null;
    $enc_type_exp     = $type_exposure   !== '' ? Encryption::encrypt($type_exposure)   : null;
    $enc_source_exp   = $source_exposure !== '' ? Encryption::encrypt($source_exposure) : null;
    $enc_bite_loc     = $bite_location   !== '' ? Encryption::encrypt($bite_location)   : null;
    $enc_exp_cat      = Encryption::encrypt($exp_category);
    $enc_pro_des      = Encryption::encrypt($pro_designation);
    $enc_last_arv     = $last_arv_date   !== '' ? Encryption::encrypt($last_arv_date)   : null;
    $enc_arv_brand    = $prev_arv_brand  !== '' ? Encryption::encrypt($prev_arv_brand)  : null;
    $enc_tig_date     = $tig_date        !== '' ? Encryption::encrypt($tig_date)        : null;
    $enc_tig_site     = $tig_site        !== '' ? Encryption::encrypt($tig_site)        : null;
    $enc_tig_type     = $tig_type        !== '' ? Encryption::encrypt($tig_type)        : null;
    $enc_rig_type     = $rig_type        !== '' ? Encryption::encrypt($rig_type)        : null;
    $enc_erig_dos     = $erig_dosage     !== '' ? Encryption::encrypt($erig_dosage)     : null;
    $enc_rig_adm      = $rig_administered_by !== '' ? Encryption::encrypt($rig_administered_by) : null;
    $enc_rec_status   = Encryption::encrypt($record_status);
    $enc_animal_stat  = $animal_status   !== '' ? Encryption::encrypt($animal_status)   : null;
    $enc_branch_scope = Encryption::encrypt($branch_scope);
    $enc_remarks      = $remarks         !== '' ? Encryption::encrypt($remarks)         : null;

    $sql = "INSERT INTO patient_record
                (id, patient_no, patient_no_idx,
                 patient_name, patient_name_idx,
                 dob,
                 gender, gender_idx,
                 contact, contact_idx,
                 address,
                 email,
                 initial_branch, initial_branch_idx,
                 transferred_branch, transferred_branch_idx,
                 date_exposure, date_exposure_idx,
                 place_exposure,
                 type_exposure, source_exposure, bite_location,
                 exp_category, exp_category_idx,
                 pro_designation, pro_designation_idx,
                 last_arv_date, prev_arv_brand,
                 tig_date, tig_site, tig_type,
                 rig_type, wound_infilt, weight_based,
                 erig_dosage, rig_administered_by,
                 record_status, record_status_idx,
                 animal_status, remarks,
                 created_by,
                 branch_scope, branch_scope_idx)
            VALUES
                (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";

    $stmt = $db->prepare($sql);
    $stmt->bind_param(
        'ssssssssssssssssssssssssssssssssiisssssssss',
        $uuid, $patient_no, $patientNoIdx,
        $enc_name, $nameIdx,
        $enc_dob,
        $enc_gender, $genderIdx,
        $enc_contact, $contactIdx,
        $enc_address,
        $enc_email,
        $enc_init_branch, $initialBranchIdx,
        $enc_trans_br, $transferredBranchIdx,
        $enc_date_exp, $dateExposureIdx,
        $enc_place_exp,
        $enc_type_exp, $enc_source_exp, $enc_bite_loc,
        $enc_exp_cat, $expCategoryIdx,
        $enc_pro_des, $proDesignationIdx,
        $enc_last_arv, $enc_arv_brand,
        $enc_tig_date, $enc_tig_site, $enc_tig_type,
        $enc_rig_type, $wound_infilt, $weight_based,
        $enc_erig_dos, $enc_rig_adm,
        $enc_rec_status, $recordStatusIdx,
        $enc_animal_stat, $enc_remarks,
        $created_by,
        $enc_branch_scope, $branchScopeIdx
    );

    if (!$stmt->execute()) {
        $err = $stmt->error;
        $stmt->close();
        safeRedirect($redirect_base, ['error' => "Save failed: $err"]);
    }
    $stmt->close();

//     foreach ($doses as $dose) {
//         if ($dose['date'] === '') continue;
//         $doseUUID   = makeUUID();
//         $dose_date  = $dose['date'];
//         $dose_site  = $dose['site']  !== '' ? Encryption::encrypt($dose['site'])  : null;
//         $dose_brand = $dose['brand'] !== '' ? Encryption::encrypt($dose['brand']) : null;
//         $dose_lbl   = $dose['label'];
//         $dstmt = $db->prepare(
//             "INSERT INTO vaccination_doses (id, record_id, dose_label, dose_date, dose_site, dose_brand)
//             VALUES (?,?,?,?,?,?)"
//         );
//         $dstmt->bind_param('ssssss', $doseUUID, $uuid, $dose_lbl, $dose_date, $dose_site, $dose_brand);
//         $dstmt->execute();
//         $dstmt->close();
//     }

//     safeRedirect($redirect_base, [
//         'success' => "Record for {$patient_name} ({$patient_no}) saved successfully.",
//     ]);
// }

foreach ($doses as $dose) {
        if ($dose['date'] === '') continue;
        $doseUUID   = makeUUID();
        $dose_date  = $dose['date'];
        $dose_site  = $dose['site']  !== '' ? Encryption::encrypt($dose['site'])  : null;
        $dose_brand = $dose['brand'] !== '' ? Encryption::encrypt($dose['brand']) : null;
        $dose_lbl   = $dose['label'];
        $dose_qty   = $dose['qty'];
        $dstmt = $db->prepare(
            "INSERT INTO vaccination_doses (id, record_id, dose_label, dose_date, dose_site, dose_brand, dose_qty)
            VALUES (?,?,?,?,?,?,?)"
        );
        $dstmt->bind_param('ssssssi', $doseUUID, $uuid, $dose_lbl, $dose_date, $dose_site, $dose_brand, $dose_qty);
        $dstmt->execute();
        $dstmt->close();
    }

    // ── Deduct ARV stock for doses actually administered ──────────────────
    deductDoseStock($db, $doses);

    // ── Auto-create a patient portal account for brand-new patients ────────────
    $new_patient_username = null;
    $new_patient_password = null;

    if ($is_new_patient) {
        // Username suggestion from the patient's full name: first.last, lowercased
        $nameParts = array_values(array_filter(preg_split('/\s+/', trim($patient_name))));

        if (count($nameParts) >= 2) {
            $usernameBase = strtolower($nameParts[0]) . '.' . strtolower(end($nameParts));
        } elseif (count($nameParts) === 1) {
            $usernameBase = strtolower($nameParts[0]);
        } else {
            $usernameBase = 'patient';
        }
        $usernameBase = preg_replace('/[^a-z0-9.]/', '', $usernameBase);
        if ($usernameBase === '') $usernameBase = 'patient';

        // Ensure uniqueness — append 2, 3, 4… if taken
        $username = $usernameBase;
        $suffix   = 1;
        while (true) {
            $uChk = $db->prepare("SELECT 1 FROM patient WHERE username = ? LIMIT 1");
            $uChk->bind_param('s', $username);
            $uChk->execute();
            $uChk->store_result();
            $taken = $uChk->num_rows > 0;
            $uChk->close();
            if (!$taken) break;
            $suffix++;
            $username = $usernameBase . $suffix;
        }

        // Password = last 8 digits of the patient number, e.g. P-1234-5678-9012 -> 56789012
        $digitsOnly  = preg_replace('/\D/', '', $patient_no);
        $rawPassword = substr($digitsOnly, -8);
        if (strlen($rawPassword) < 8) {
            $rawPassword = str_pad($rawPassword, 8, '0', STR_PAD_LEFT);
        }
        $hashedPassword = password_hash($rawPassword, PASSWORD_DEFAULT);
        $patientAcctId  = mintPatientAccountId($db);
        $patientUUID    = makeUUID();

        $pstmt = $db->prepare(
            "INSERT INTO patient
                (id, patient_id, username, password,
                 full_name, full_name_idx, birthdate, gender,
                 contact, contact_idx, address, email,
                 linked_record_no)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)"
        );
        $pstmt->bind_param(
            'sssssssssssss',
            $patientUUID, $patientAcctId, $username, $hashedPassword,
            $enc_name, $nameIdx, $enc_dob, $gender,
            $enc_contact, $contactIdx, $enc_address, $enc_email,
            $patient_no
        );
        $pstmt->execute();
        $pstmt->close();

        $new_patient_username = $username;
        $new_patient_password = $rawPassword;
    }

    // ── Email the patient their credentials + schedule (new patients only) ──
    if ($new_patient_username !== null && $email !== '') {
        $doseOffsets = ['Day 0' => 0, 'Day 3' => 3, 'Day 7' => 7, 'Day 21/28' => 21];
        $scheduleLabels = match ($exp_category) {
            'I'       => [],
            'Booster' => ['Day 0', 'Day 3'],
            default   => ['Day 0', 'Day 3', 'Day 7', 'Day 21/28'],
        };

        $baseline = '';
        foreach ($doses as $d) {
            if ($d['label'] === 'Day 0' && $d['date'] !== '') { $baseline = $d['date']; break; }
        }
        if ($baseline === '') $baseline = $date_exposure;

        $scheduleForEmail = [];
        foreach ($scheduleLabels as $label) {
            $due = '';
            if ($baseline !== '') {
                try {
                    $dt = new DateTime($baseline);
                    $dt->modify('+' . $doseOffsets[$label] . ' days');
                    $due = $dt->format('Y-m-d');
                } catch (Exception $e) {}
            }
            $scheduleForEmail[] = ['label' => $label, 'due' => $due !== '' ? $due : 'TBD'];
        }

        $emailHtml = EmailTemplates::welcomeWithSchedule(
            $patient_name, $patient_no, $new_patient_username, $new_patient_password, $scheduleForEmail
        );
        Mailer::send($email, $patient_name, 'Welcome to iVAX — Your Portal Account & Vaccination Schedule', $emailHtml);
    }

    $successMsg = "Record for {$patient_name} ({$patient_no}) saved successfully.";
    if ($new_patient_username !== null) {
        $successMsg .= " Patient portal account created — username: {$new_patient_username}, password: {$new_patient_password}.";
    }

    safeRedirect($redirect_base, ['success' => $successMsg]);
}

// ══════════════════════════════════════════════════════════════════════════════
// ACTION: update_record  (POST — edit existing record)
// ══════════════════════════════════════════════════════════════════════════════
if ($action === 'update_record' && $_SERVER['REQUEST_METHOD'] === 'POST') {

    $record_id = trim($_POST['record_id'] ?? '');
    if ($record_id === '') {
        safeRedirect($redirect_base, ['error' => 'Invalid record.']);
    }

    // Branch scope guard
    if (!$is_super_admin) {
        $chk = $db->prepare("SELECT branch_scope_idx, transferred_branch_idx FROM patient_record WHERE id = ? LIMIT 1");
        $chk->bind_param('s', $record_id);
        $chk->execute();
        $chkRow = $chk->get_result()->fetch_assoc();
        $chk->close();

        $callerBranchIdx = BlindIndex::of($caller_branch, 'branch_scope');
        $callerTransIdx  = BlindIndex::of($caller_branch, 'transferred_branch');
        $matchesBranch   = $chkRow && $chkRow['branch_scope_idx'] === $callerBranchIdx;
        $matchesTrans    = $chkRow && $chkRow['transferred_branch_idx'] !== null
                            && $chkRow['transferred_branch_idx'] === $callerTransIdx;

        if (!$chkRow || (!$matchesBranch && !$matchesTrans)) {
            safeRedirect($redirect_base, ['error' => 'Permission denied. Not within the branch scope.']);
        }
    }

    // Collect fields (same as save_record)
    $patient_no    = trim($_POST['patient_no']    ?? '');
    // $patient_name  = trim($_POST['patient_name']  ?? '');
    $patient_name = normalizeName($_POST['patient_name'] ?? '');
    $dob           = trim($_POST['dob']           ?? '');
    $gender        = trim($_POST['gender']        ?? '');
    $contact_raw   = trim($_POST['contact']       ?? '');
    $address       = trim($_POST['address']       ?? '');
    $email         = trim($_POST['email']         ?? '');

    $initial_branch     = trim($_POST['initial_branch']     ?? '');
    $transferred_branch = trim($_POST['transferred_branch'] ?? '');

    $date_exposure   = trim($_POST['date_exposure']   ?? '');
    $place_exposure  = trim($_POST['place_exposure']  ?? '');
    $type_exposure   = trim($_POST['type_exposure']   ?? '');
    $source_exposure = trim($_POST['source_exposure'] ?? '');
    $bite_location   = trim($_POST['bite_location']   ?? '');
    $exp_category    = trim($_POST['expCategory']     ?? '');
    $pro_designation = trim($_POST['proDesignation']  ?? '');

    $last_arv_date  = trim($_POST['last_arv_date']  ?? '');
    $prev_arv_brand = trim($_POST['prev_arv_brand'] ?? '');

    $tig_date = trim($_POST['tig_date'] ?? '');
    $tig_site = trim($_POST['tig_site'] ?? '');
    $tig_type = trim($_POST['tig_type'] ?? '');

    $rig_type            = trim($_POST['rigType']            ?? '');
    $wound_infilt        = isset($_POST['wound_infilt']) ? 1 : 0;
    $weight_based        = isset($_POST['weight_based']) ? 1 : 0;
    $erig_dosage         = trim($_POST['erig_dosage']        ?? '');
    $rig_administered_by = trim($_POST['rig_administered_by'] ?? '');

    $record_status = trim($_POST['record_status'] ?? 'Ongoing');
    $animal_status = trim($_POST['animal_status'] ?? '');
    $remarks       = trim($_POST['remarks']       ?? '');

    $doses = [
        ['label' => 'Day 0',     'date' => trim($_POST['dose_day0_date']  ?? ''), 'site' => trim($_POST['dose_day0_site']  ?? ''), 'brand' => trim($_POST['dose_day0_brand']  ?? ''), 'qty' => max(0, (int)($_POST['dose_day0_qty']  ?? 0))],
        ['label' => 'Day 3',     'date' => trim($_POST['dose_day3_date']  ?? ''), 'site' => trim($_POST['dose_day3_site']  ?? ''), 'brand' => trim($_POST['dose_day3_brand']  ?? ''), 'qty' => max(0, (int)($_POST['dose_day3_qty']  ?? 0))],
        ['label' => 'Day 7',     'date' => trim($_POST['dose_day7_date']  ?? ''), 'site' => trim($_POST['dose_day7_site']  ?? ''), 'brand' => trim($_POST['dose_day7_brand']  ?? ''), 'qty' => max(0, (int)($_POST['dose_day7_qty']  ?? 0))],
        ['label' => 'Day 21/28', 'date' => trim($_POST['dose_day21_date'] ?? ''), 'site' => trim($_POST['dose_day21_site'] ?? ''), 'brand' => trim($_POST['dose_day21_brand'] ?? ''), 'qty' => max(0, (int)($_POST['dose_day21_qty'] ?? 0))],
    ];

    $missing_rig = ($exp_category === 'III') &&
        ($rig_type === '' || $erig_dosage === '' || $rig_administered_by === '');

    $missing_booster = ($exp_category === 'Booster') &&
        ($last_arv_date === '' || $prev_arv_brand === '');

    if ($patient_name === '' || $dob === '' || $gender === '' ||
        $contact_raw === '' || $address === '' || $email === '' ||
        $initial_branch === '' ||
        $date_exposure === '' || $place_exposure === '' || $type_exposure === '' ||
        $source_exposure === '' || $bite_location === '' ||
        $tig_date === '' || $tig_site === '' || $tig_type === '' ||
        $missing_rig || $missing_booster || 
        !validFullName($patient_name) ||
        !in_array($exp_category,    ['I','II','III','Booster'], true) ||
        !in_array($pro_designation, ['PEP','PREP','Booster'],   true)) {
        safeRedirect($redirect_base, [
            'error' => 'Please fill in all required fields, including Patient Information, History of Biting Incident, Exposure Category, Prophylaxis Designation, and Co-Administered Biologics.',
        ]);
    }

    // Blind indexes
    $nameIdx      = BlindIndex::of($patient_name, 'full_name');
    $patientNoIdx = BlindIndex::of($patient_no,   'patient_no');
    $contactIdx   = $contact_raw !== '' ? BlindIndex::of($contact_raw, 'contact') : null;

    // Encrypt
// ── Blind indexes ─────────────────────────────────────────────────────────
    $genderIdx         = BlindIndex::of($gender,         'gender');
    $initialBranchIdx  = BlindIndex::of($initial_branch, 'initial_branch');
    $transferredBranchIdx = $transferred_branch !== '' ? BlindIndex::of($transferred_branch, 'transferred_branch') : null;
    $expCategoryIdx    = BlindIndex::of($exp_category,   'exp_category');
    $proDesignationIdx = BlindIndex::of($pro_designation,'pro_designation');
    $recordStatusIdx   = BlindIndex::of($record_status,  'record_status');
    $branch_scope      = $is_super_admin ? $initial_branch : $caller_branch;
    $branchScopeIdx    = BlindIndex::of($branch_scope,   'branch_scope');
    $dateExposureIdx   = $date_exposure !== '' ? BlindIndex::of($date_exposure, 'date_exposure') : null;

    // ── Encrypt ───────────────────────────────────────────────────────────────
    $enc_name         = Encryption::encrypt($patient_name);
    $enc_dob          = Encryption::encrypt($dob);
    $enc_gender       = Encryption::encrypt($gender);
    $enc_contact      = $contact_raw !== '' ? Encryption::encrypt($contact_raw) : null;
    $enc_address      = $address     !== '' ? Encryption::encrypt($address)     : null;
    $enc_email        = $email     !== '' ? Encryption::encrypt($email)     : null;
    $enc_init_branch  = Encryption::encrypt($initial_branch);
    $enc_trans_br     = $transferred_branch !== '' ? Encryption::encrypt($transferred_branch) : null;
    $enc_date_exp     = $date_exposure !== '' ? Encryption::encrypt($date_exposure) : null;
    $enc_place_exp    = $place_exposure  !== '' ? Encryption::encrypt($place_exposure)  : null;
    $enc_type_exp     = $type_exposure   !== '' ? Encryption::encrypt($type_exposure)   : null;
    $enc_source_exp   = $source_exposure !== '' ? Encryption::encrypt($source_exposure) : null;
    $enc_bite_loc     = $bite_location   !== '' ? Encryption::encrypt($bite_location)   : null;
    $enc_exp_cat      = Encryption::encrypt($exp_category);
    $enc_pro_des      = Encryption::encrypt($pro_designation);
    $enc_last_arv     = $last_arv_date   !== '' ? Encryption::encrypt($last_arv_date)   : null;
    $enc_arv_brand    = $prev_arv_brand  !== '' ? Encryption::encrypt($prev_arv_brand)  : null;
    $enc_tig_date     = $tig_date        !== '' ? Encryption::encrypt($tig_date)        : null;
    $enc_tig_site     = $tig_site        !== '' ? Encryption::encrypt($tig_site)        : null;
    $enc_tig_type     = $tig_type        !== '' ? Encryption::encrypt($tig_type)        : null;
    $enc_rig_type     = $rig_type        !== '' ? Encryption::encrypt($rig_type)        : null;
    $enc_erig_dos     = $erig_dosage     !== '' ? Encryption::encrypt($erig_dosage)     : null;
    $enc_rig_adm      = $rig_administered_by !== '' ? Encryption::encrypt($rig_administered_by) : null;
    $enc_rec_status   = Encryption::encrypt($record_status);
    $enc_animal_stat  = $animal_status   !== '' ? Encryption::encrypt($animal_status)   : null;
    $enc_branch_scope = Encryption::encrypt($branch_scope);
    $enc_remarks      = $remarks         !== '' ? Encryption::encrypt($remarks)         : null;

    $sql = "UPDATE patient_record SET
                patient_no              = ?,
                patient_no_idx          = ?,
                patient_name            = ?,
                patient_name_idx        = ?,
                dob                     = ?,
                gender                  = ?,
                gender_idx              = ?,
                contact                 = ?,
                contact_idx             = ?,
                address                 = ?,
                email                   = ?,
                initial_branch          = ?,
                initial_branch_idx      = ?,
                transferred_branch      = ?,
                transferred_branch_idx  = ?,
                date_exposure           = ?,
                date_exposure_idx       = ?,
                place_exposure          = ?,
                type_exposure           = ?,
                source_exposure         = ?,
                bite_location           = ?,
                exp_category            = ?,
                exp_category_idx        = ?,
                pro_designation         = ?,
                pro_designation_idx     = ?,
                last_arv_date           = ?,
                prev_arv_brand          = ?,
                tig_date                = ?,
                tig_site                = ?,
                tig_type                = ?,
                rig_type                = ?,
                wound_infilt            = ?,
                weight_based            = ?,
                erig_dosage             = ?,
                rig_administered_by     = ?,
                record_status           = ?,
                record_status_idx       = ?,
                animal_status           = ?,
                remarks                 = ?,
                branch_scope            = ?,
                branch_scope_idx        = ?
            WHERE id = ?";

    $stmt = $db->prepare($sql);
    $stmt->bind_param(
        'sssssssssssssssssssssssssssssssiisssssssss',
        $patient_no, $patientNoIdx,
        $enc_name, $nameIdx,
        $enc_dob,
        $enc_gender, $genderIdx,
        $enc_contact, $contactIdx,
        $enc_address,
        $enc_email,
        $enc_init_branch, $initialBranchIdx,
        $enc_trans_br, $transferredBranchIdx,
        $enc_date_exp, $dateExposureIdx,
        $enc_place_exp,
        $enc_type_exp, $enc_source_exp, $enc_bite_loc,
        $enc_exp_cat, $expCategoryIdx,
        $enc_pro_des, $proDesignationIdx,
        $enc_last_arv, $enc_arv_brand,
        $enc_tig_date, $enc_tig_site, $enc_tig_type,
        $enc_rig_type, $wound_infilt, $weight_based,
        $enc_erig_dos, $enc_rig_adm,
        $enc_rec_status, $recordStatusIdx,
        $enc_animal_stat, $enc_remarks,
        $enc_branch_scope, $branchScopeIdx,
        $record_id
    );


    if (!$stmt->execute()) {
        $err = $stmt->error;
        $stmt->close();
        safeRedirect($redirect_base, ['error' => "Update failed: $err"]);
    }
    $stmt->close();

    // ── Reverse stock deducted for the doses as they currently stand, BEFORE
    // deleting them, so editing a record doesn't double-deduct or leak stock.
    restoreExistingDoseStock($db, $record_id);

    // Replace doses: delete old, insert new
    $del = $db->prepare("DELETE FROM vaccination_doses WHERE record_id = ?");
    $del->bind_param('s', $record_id);
    $del->execute();
    $del->close();

    foreach ($doses as $dose) {
        if ($dose['date'] === '') continue;
        $doseUUID   = makeUUID();
        $dose_date  = $dose['date'];
        $dose_site  = $dose['site']  !== '' ? Encryption::encrypt($dose['site'])  : null;
        $dose_brand = $dose['brand'] !== '' ? Encryption::encrypt($dose['brand']) : null;
        $dose_lbl   = $dose['label'];
        $dose_qty   = $dose['qty'];
        $dstmt = $db->prepare(
            "INSERT INTO vaccination_doses (id, record_id, dose_label, dose_date, dose_site, dose_brand, dose_qty)
             VALUES (?,?,?,?,?,?,?)"
        );
        $dstmt->bind_param('ssssssi', $doseUUID, $record_id, $dose_lbl, $dose_date, $dose_site, $dose_brand, $dose_qty);
        $dstmt->execute();
        $dstmt->close();
    }

    // ── Deduct stock for the (new) doses actually administered ─────────────
    deductDoseStock($db, $doses);

    safeRedirect($redirect_base, [
        'success' => "Record for {$patient_name} ({$patient_no}) updated successfully.",
    ]);
}

// ══════════════════════════════════════════════════════════════════════════════
// ACTION: update_patient_account (POST) — reset a patient portal account's
//         username and/or password, triggered from the account icon.
// ══════════════════════════════════════════════════════════════════════════════
if ($action === 'update_patient_account' && $_SERVER['REQUEST_METHOD'] === 'POST') {

    $patient_no       = trim($_POST['acct_patient_no']        ?? '');
    $new_username     = trim($_POST['acct_username']           ?? '');
    $new_password     = trim($_POST['acct_password']           ?? '');
    $confirm_password = trim($_POST['acct_password_confirm']   ?? '');

    if ($patient_no === '' || $new_username === '') {
        safeRedirect($redirect_base, ['error' => 'Username is required.']);
    }
    if ($new_password !== '' && $new_password !== $confirm_password) {
        safeRedirect($redirect_base, ['error' => 'Passwords do not match.']);
    }
    if ($new_password !== '' && strlen($new_password) < 8) {
        safeRedirect($redirect_base, ['error' => 'Password must be at least 8 characters.']);
    }

    $pstmt = $db->prepare("SELECT id, username FROM patient WHERE linked_record_no = ? LIMIT 1");
    $pstmt->bind_param('s', $patient_no);
    $pstmt->execute();
    $pRow = $pstmt->get_result()->fetch_assoc();
    $pstmt->close();

    if (!$pRow) {
        safeRedirect($redirect_base, ['error' => 'No portal account found for this patient.']);
    }

    // Branch scope guard — same rule used elsewhere in this file
    if (!$is_super_admin) {
        $chk = $db->prepare("SELECT branch_scope_idx, transferred_branch_idx FROM patient_record WHERE patient_no = ? LIMIT 1");
        $chk->bind_param('s', $patient_no);
        $chk->execute();
        $chkRow = $chk->get_result()->fetch_assoc();
        $chk->close();

        $callerBranchIdx = BlindIndex::of($caller_branch, 'branch_scope');
        $callerTransIdx  = BlindIndex::of($caller_branch, 'transferred_branch');
        $matchesBranch   = $chkRow && $chkRow['branch_scope_idx'] === $callerBranchIdx;
        $matchesTrans    = $chkRow && $chkRow['transferred_branch_idx'] !== null
                            && $chkRow['transferred_branch_idx'] === $callerTransIdx;

        if (!$chkRow || (!$matchesBranch && !$matchesTrans)) {
            safeRedirect($redirect_base, ['error' => 'Permission denied.']);
        }
    }

    // Username uniqueness (excluding this same account)
    if ($new_username !== $pRow['username']) {
        $uChk = $db->prepare("SELECT 1 FROM patient WHERE username = ? AND id != ? LIMIT 1");
        $uChk->bind_param('ss', $new_username, $pRow['id']);
        $uChk->execute();
        $uChk->store_result();
        $taken = $uChk->num_rows > 0;
        $uChk->close();

        if ($taken) {
            safeRedirect($redirect_base, ['error' => 'That username is already taken.']);
        }
    }

    if ($new_password !== '') {
        $hashed = password_hash($new_password, PASSWORD_DEFAULT);
        $upd = $db->prepare("UPDATE patient SET username = ?, password = ? WHERE id = ?");
        $upd->bind_param('sss', $new_username, $hashed, $pRow['id']);
    } else {
        $upd = $db->prepare("UPDATE patient SET username = ? WHERE id = ?");
        $upd->bind_param('ss', $new_username, $pRow['id']);
    }

    if (!$upd->execute()) {
        $err = $upd->error;
        $upd->close();
        safeRedirect($redirect_base, ['error' => "Account update failed: $err"]);
    }
    $upd->close();

    $msg = "Portal account updated — username: {$new_username}";
    $msg .= $new_password !== '' ? ' (password changed).' : '.';
    safeRedirect($redirect_base, ['success' => $msg]);
}

// ══════════════════════════════════════════════════════════════════════════════
// ACTION: delete_record  (POST)
// ══════════════════════════════════════════════════════════════════════════════
// if ($action === 'delete_record' && $_SERVER['REQUEST_METHOD'] === 'POST') {

//     if ($is_staff) {
//         http_response_code(403);
//         safeRedirect($redirect_base, [
//             'error' => 'Permission denied. Staff accounts cannot delete records.',
//         ]);
//     }

//     $record_id = trim($_POST['del_record_id'] ?? '');

//     if ($record_id === '') {
//         safeRedirect($redirect_base, ['error' => 'Invalid record.']);
//     }

//     if (!$is_super_admin) {
//         $chk = $db->prepare("SELECT branch_scope_idx, transferred_branch_idx FROM patient_record WHERE id = ? LIMIT 1");
//         $chk->bind_param('s', $record_id);
//         $chk->execute();
//         $chkRow = $chk->get_result()->fetch_assoc();
//         $chk->close();

//         $callerBranchIdx = BlindIndex::of($caller_branch, 'branch_scope');
//         $callerTransIdx  = BlindIndex::of($caller_branch, 'transferred_branch');
//         $matchesBranch   = $chkRow && $chkRow['branch_scope_idx'] === $callerBranchIdx;
//         $matchesTrans    = $chkRow && $chkRow['transferred_branch_idx'] !== null
//                             && $chkRow['transferred_branch_idx'] === $callerTransIdx;

//         if (!$chkRow || (!$matchesBranch && !$matchesTrans)) {
//             safeRedirect($redirect_base, ['error' => 'Permission denied.']);
//         }
//     }

//     $del = $db->prepare("DELETE FROM patient_record WHERE id = ?");
//     $del->bind_param('s', $record_id);
//     $del->execute();
//     $del->close();

//     safeRedirect($redirect_base, ['success' => 'Record deleted successfully.']);
// }

// ══════════════════════════════════════════════════════════════════════════════
// ACTION: delete_patient_all (POST) — delete ALL records for a patient
//         (used by the table row Delete button). Admin only.
// ══════════════════════════════════════════════════════════════════════════════
if ($action === 'delete_patient_all' && $_SERVER['REQUEST_METHOD'] === 'POST') {

    if ($is_staff) {
        http_response_code(403);
        safeRedirect($redirect_base, ['error' => 'Permission denied. Staff accounts cannot delete records.']);
    }

    $record_id = trim($_POST['del_record_id'] ?? '');
    if ($record_id === '') {
        safeRedirect($redirect_base, ['error' => 'Invalid record.']);
    }

    $chk = $db->prepare("SELECT patient_no, branch_scope_idx, transferred_branch_idx FROM patient_record WHERE id = ? LIMIT 1");
    $chk->bind_param('s', $record_id);
    $chk->execute();
    $chkRow = $chk->get_result()->fetch_assoc();
    $chk->close();

    if (!$chkRow) {
        safeRedirect($redirect_base, ['error' => 'Record not found.']);
    }

    $callerBranchIdx = $is_super_admin ? null : BlindIndex::of($caller_branch, 'branch_scope');
    $callerTransIdx  = $is_super_admin ? null : BlindIndex::of($caller_branch, 'transferred_branch');

    if (!$is_super_admin) {
        $matchesBranch = $chkRow['branch_scope_idx'] === $callerBranchIdx;
        $matchesTrans  = $chkRow['transferred_branch_idx'] !== null
                         && $chkRow['transferred_branch_idx'] === $callerTransIdx;
        if (!$matchesBranch && !$matchesTrans) {
            safeRedirect($redirect_base, ['error' => 'Permission denied.']);
        }
    }

    $patient_no = $chkRow['patient_no'];

    if ($is_super_admin) {
        $del = $db->prepare("DELETE FROM patient_record WHERE patient_no = ?");
        $del->bind_param('s', $patient_no);
    } else {
        $del = $db->prepare(
            "DELETE FROM patient_record
             WHERE patient_no = ?
               AND (branch_scope_idx = ? OR transferred_branch_idx = ?)"
        );
        $del->bind_param('sss', $patient_no, $callerBranchIdx, $callerTransIdx);
    }
    $del->execute();
    $count = $del->affected_rows;
    $del->close();

    // ── Clean up orphaned portal account ──
    $acctDeleted = false;
    if ($count > 0 && $patient_no !== '') {
        $remain = $db->prepare("SELECT 1 FROM patient_record WHERE patient_no = ? LIMIT 1");
        $remain->bind_param('s', $patient_no);
        $remain->execute();
        $remain->store_result();
        $stillHasRecords = $remain->num_rows > 0;
        $remain->close();

        if (!$stillHasRecords) {
            $pdel = $db->prepare("DELETE FROM patient WHERE linked_record_no = ?");
            $pdel->bind_param('s', $patient_no);
            $pdel->execute();
            $acctDeleted = $pdel->affected_rows > 0;
            $pdel->close();
        }
    }

    $msg = "Deleted {$count} record(s) for this patient.";
    if ($acctDeleted) $msg .= ' Portal account also removed.';
    safeRedirect($redirect_base, ['success' => $msg]);
}

// ══════════════════════════════════════════════════════════════════════════════
// ACTION: delete_patients_bulk (POST) — delete ALL records for each selected
//         patient (used by the main table's row-checkbox bulk delete). Admin only.
// ══════════════════════════════════════════════════════════════════════════════
if ($action === 'delete_patients_bulk' && $_SERVER['REQUEST_METHOD'] === 'POST') {

    if ($is_staff) {
        http_response_code(403);
        safeRedirect($redirect_base, [
            'error' => 'Permission denied. Staff accounts cannot delete records.',
        ]);
    }

    $idsRaw = $_POST['record_ids'] ?? '';
    $ids = array_values(array_filter(array_map('trim', explode(',', $idsRaw))));

    if (empty($ids)) {
        safeRedirect($redirect_base, ['error' => 'No patients selected for deletion.']);
    }

    $callerBranchIdx = $is_super_admin ? null : BlindIndex::of($caller_branch, 'branch_scope');
    $callerTransIdx  = $is_super_admin ? null : BlindIndex::of($caller_branch, 'transferred_branch');

    $deletedPatients = 0;
    $deletedRecords  = 0;
    $deletedAccounts = 0;
    $processedNos    = []; // avoid re-deleting if two selected rows belong to the same patient

    foreach ($ids as $record_id) {
        $chk = $db->prepare("SELECT patient_no, branch_scope_idx, transferred_branch_idx FROM patient_record WHERE id = ? LIMIT 1");
        $chk->bind_param('s', $record_id);
        $chk->execute();
        $chkRow = $chk->get_result()->fetch_assoc();
        $chk->close();

        if (!$chkRow) continue;

        if (!$is_super_admin) {
            $matchesBranch = $chkRow['branch_scope_idx'] === $callerBranchIdx;
            $matchesTrans  = $chkRow['transferred_branch_idx'] !== null
                                && $chkRow['transferred_branch_idx'] === $callerTransIdx;
            if (!$matchesBranch && !$matchesTrans) continue; // outside caller's scope — skip silently
        }

        $patient_no = $chkRow['patient_no'];
        if ($patient_no === '' || isset($processedNos[$patient_no])) continue;
        $processedNos[$patient_no] = true;

        if ($is_super_admin) {
            $del = $db->prepare("DELETE FROM patient_record WHERE patient_no = ?");
            $del->bind_param('s', $patient_no);
        } else {
            $del = $db->prepare(
                "DELETE FROM patient_record
                 WHERE patient_no = ?
                   AND (branch_scope_idx = ? OR transferred_branch_idx = ?)"
            );
            $del->bind_param('sss', $patient_no, $callerBranchIdx, $callerTransIdx);
        }
        $del->execute();
        $affected = $del->affected_rows;
        $del->close();

        if ($affected > 0) {
            $deletedPatients++;
            $deletedRecords += $affected;

            // ── Clean up orphaned portal account for this patient ───────────
            $remain = $db->prepare("SELECT 1 FROM patient_record WHERE patient_no = ? LIMIT 1");
            $remain->bind_param('s', $patient_no);
            $remain->execute();
            $remain->store_result();
            $stillHasRecords = $remain->num_rows > 0;
            $remain->close();

            if (!$stillHasRecords) {
                $pdel = $db->prepare("DELETE FROM patient WHERE linked_record_no = ?");
                $pdel->bind_param('s', $patient_no);
                $pdel->execute();
                if ($pdel->affected_rows > 0) $deletedAccounts++;
                $pdel->close();
            }
        }
    }

    $msg = "Deleted {$deletedPatients} patient(s) — {$deletedRecords} total record(s) removed.";
    if ($deletedAccounts > 0) {
        $msg .= " {$deletedAccounts} portal account(s) also removed.";
    }
    safeRedirect($redirect_base, ['success' => $msg]);
}

// ══════════════════════════════════════════════════════════════════════════════
// ACTION: delete_records_bulk (POST, AJAX) — delete a specific set of records
//         (used by the View Record → History tab checkbox delete). Admin only.
// ══════════════════════════════════════════════════════════════════════════════
if ($action === 'delete_records_bulk' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json');

    if ($is_staff) {
        http_response_code(403);
        echo json_encode(['error' => 'Permission denied. Staff accounts cannot delete records.']);
        exit;
    }

    $idsRaw = $_POST['record_ids'] ?? '';
    $ids = array_values(array_filter(array_map('trim', explode(',', $idsRaw))));

    if (empty($ids)) {
        echo json_encode(['error' => 'No records specified.']);
        exit;
    }

    $callerBranchIdx = $is_super_admin ? null : BlindIndex::of($caller_branch, 'branch_scope');
    $callerTransIdx  = $is_super_admin ? null : BlindIndex::of($caller_branch, 'transferred_branch');

    $deleted = 0;
    $affectedPatientNos = []; // ── NOTE: track patient_no of every record we actually delete

    foreach ($ids as $record_id) {
        // ── NOTE: now also selects patient_no regardless of super admin status ──
        $chk = $db->prepare("SELECT patient_no, branch_scope_idx, transferred_branch_idx FROM patient_record WHERE id = ? LIMIT 1");
        $chk->bind_param('s', $record_id);
        $chk->execute();
        $chkRow = $chk->get_result()->fetch_assoc();
        $chk->close();

        if (!$chkRow) continue;

        if (!$is_super_admin) {
            $matchesBranch = $chkRow['branch_scope_idx'] === $callerBranchIdx;
            $matchesTrans  = $chkRow['transferred_branch_idx'] !== null
                                && $chkRow['transferred_branch_idx'] === $callerTransIdx;

            if (!$matchesBranch && !$matchesTrans) {
                continue; // outside caller's scope, skip silently
            }
        }

        $del = $db->prepare("DELETE FROM patient_record WHERE id = ?");
        $del->bind_param('s', $record_id);
        $del->execute();
        if ($del->affected_rows > 0) {
            $deleted++;
            if (!empty($chkRow['patient_no'])) {
                $affectedPatientNos[$chkRow['patient_no']] = true;
            }
        }
        $del->close();
    }

    // ── Clean up orphaned portal accounts for any patient left with 0 records ──
    $accountsDeleted = 0;
    foreach (array_keys($affectedPatientNos) as $patient_no) {
        $remain = $db->prepare("SELECT 1 FROM patient_record WHERE patient_no = ? LIMIT 1");
        $remain->bind_param('s', $patient_no);
        $remain->execute();
        $remain->store_result();
        $stillHasRecords = $remain->num_rows > 0;
        $remain->close();

        if (!$stillHasRecords) {
            $pdel = $db->prepare("DELETE FROM patient WHERE linked_record_no = ?");
            $pdel->bind_param('s', $patient_no);
            $pdel->execute();
            if ($pdel->affected_rows > 0) $accountsDeleted++;
            $pdel->close();
        }
    }

    echo json_encode([
        'success'          => true,
        'deleted'          => $deleted,
        'accounts_deleted' => $accountsDeleted,
    ]);
    exit;
}

// ── Fallback ──────────────────────────────────────────────────────────────────
header("Location: {$redirect_base}");
exit;