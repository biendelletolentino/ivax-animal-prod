<?php
// admin/report_handler.php
// Generates downloadable PDF (visual) and Excel (data) reports for
// patient vaccination records. Mirrors the auth / branch-scope /
// decryption rules used in record_handler.php.
//
// Requires (via Composer):
//   composer require tecnickcom/tcpdf phpoffice/phpspreadsheet
//
// Place this file in the same /admin/ folder as record_handler.php.

declare(strict_types=1);

require_once __DIR__ . '/../auth/guard.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/blind_index.php';
require_once __DIR__ . '/../../vendor/autoload.php'; // TCPDF + PhpSpreadsheet

use PhpOffice\PhpSpreadsheet\Spreadsheet;
use PhpOffice\PhpSpreadsheet\Writer\Xlsx;
use PhpOffice\PhpSpreadsheet\Style\Fill;


$role = $_SESSION['role'] ?? '';

// Admin + Staff generate reports for records within their branch scope
// (branchGuardOrDie() below). Patients may only generate reports for
// their own clinical records (patientGuardOrDie() below).
if (!in_array($role, ['Admin', 'Staff', 'Patient'], true)) {
    http_response_code(403);
    exit('Forbidden');
}

$is_patient = ($role === 'Patient');

const SUPER_ADMIN_ID = 'S-ADMIN-2022-2026-1011';
$is_super_admin = (!$is_patient && $_SESSION['user_id'] === SUPER_ADMIN_ID);
$caller_branch  = $is_super_admin ? '' : ($_SESSION['branch'] ?? '');

$db     = getDBConnection();

$action = $_GET['action'] ?? '';

// ── Branch-scope guard (identical rule to record_handler.php::get_record) ────
function branchGuardOrDie(mysqli $db, string $recordId, bool $isSuperAdmin, string $callerBranch): array {
    $stmt = $db->prepare("SELECT * FROM patient_record WHERE id = ? LIMIT 1");
    $stmt->bind_param('s', $recordId);
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    $stmt->close();

    if (!$row) {
        http_response_code(404);
        exit('Record not found.');
    }

    if (!$isSuperAdmin) {
        $callerBranchIdx = BlindIndex::of($callerBranch, 'branch_scope');
        $callerTransIdx  = BlindIndex::of($callerBranch, 'transferred_branch');
        $matchesBranch   = $row['branch_scope_idx'] === $callerBranchIdx;
        $matchesTrans    = $row['transferred_branch_idx'] !== null
                            && $row['transferred_branch_idx'] === $callerTransIdx;
        if (!$matchesBranch && !$matchesTrans) {
            http_response_code(403);
            exit('Permission denied.');
        }
    }
    return $row;
}

// ── Patient self-scope guard — a Patient may only pull reports for their
//    own clinical records, matched via the shared patient no.
function patientGuardOrDie(mysqli $db, string $recordId): array {
    $stmt = $db->prepare("SELECT * FROM patient_record WHERE id = ? LIMIT 1");
    $stmt->bind_param('s', $recordId);
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    $stmt->close();

    if (!$row) {
        http_response_code(404);
        exit('Record not found.');
    }

    $pstmt = $db->prepare("SELECT linked_record_no FROM patient WHERE patient_id = ? LIMIT 1");
    $pstmt->bind_param('s', $_SESSION['user_id']);
    $pstmt->execute();
    $pRow = $pstmt->get_result()->fetch_assoc();
    $pstmt->close();

    if (!$pRow || empty($pRow['linked_record_no'])
        || !hash_equals((string)$pRow['linked_record_no'], (string)$row['patient_no'])) {
        http_response_code(403);
        exit('Permission denied.');
    }

    return $row;
}

// ── Decrypt a raw patient_record row into a flat array ───────────────────────
function decryptRecord(array $row): array {
    return [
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
        'created_at'          => $row['created_at'],
    ];
}

function fetchDoses(mysqli $db, string $recordId): array {
    $dstmt = $db->prepare(
        "SELECT dose_label, dose_date, dose_site, dose_brand
         FROM   vaccination_doses
         WHERE  record_id = ?
         ORDER BY FIELD(dose_label,'Day 0','Day 3','Day 7','Day 21/28')"
    );
    $dstmt->bind_param('s', $recordId);
    $dstmt->execute();
    $rows = $dstmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $dstmt->close();

    $map = [];
    foreach ($rows as $d) {
        $map[$d['dose_label']] = [
            'date'  => $d['dose_date']  ?? '',
            'site'  => $d['dose_site']  ? Encryption::decrypt($d['dose_site'])  : '',
            'brand' => $d['dose_brand'] ? Encryption::decrypt($d['dose_brand']) : '',
        ];
    }
    return $map;
}

// Full history for a patient, scoped exactly like the table/lookup queries.
function fetchPatientHistory(mysqli $db, string $patientNo, bool $isSuperAdmin, string $callerBranch, bool $bypassScope = false): array {
    $stmt = $db->prepare(
        "SELECT * FROM patient_record WHERE patient_no = ? ORDER BY created_at DESC"
    );
    $stmt->bind_param('s', $patientNo);
    $stmt->execute();
    $rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
    $stmt->close();

    if (!$isSuperAdmin && !$bypassScope) {
        $callerBranchIdx = BlindIndex::of($callerBranch, 'branch_scope');
        $callerTransIdx  = BlindIndex::of($callerBranch, 'transferred_branch');
        $rows = array_values(array_filter($rows, function ($r) use ($callerBranchIdx, $callerTransIdx) {
            $matchesBranch = $r['branch_scope_idx'] === $callerBranchIdx;
            $matchesTrans  = $r['transferred_branch_idx'] !== null
                             && $r['transferred_branch_idx'] === $callerTransIdx;
            return $matchesBranch || $matchesTrans;
        }));
    }

    $out = [];
    foreach ($rows as $row) {
        $rec = decryptRecord($row);
        $rec['doses'] = fetchDoses($db, $row['id']);
        $out[] = $rec;
    }
    return $out;
}

// ══════════════════════════════════════════════════════════════════════════
// ROUTES
// ══════════════════════════════════════════════════════════════════════════
$recordId = trim($_GET['record_id'] ?? '');
if ($recordId === '' || !in_array($action, ['pdf_record', 'pdf_patient', 'xlsx_record', 'xlsx_patient'], true)) {
    http_response_code(400);
    exit('Invalid request.');
}

// $row = branchGuardOrDie($db, $recordId, $is_super_admin, $caller_branch);

$row = $is_patient
    ? patientGuardOrDie($db, $recordId)
    : branchGuardOrDie($db, $recordId, $is_super_admin, $caller_branch);

switch ($action) {
    case 'pdf_record':
        $rec = decryptRecord($row);
        $rec['doses'] = fetchDoses($db, $recordId);
        renderPatientPdf([$rec], "Vaccination_Record_{$rec['patient_no']}");
        break;

    case 'pdf_patient':
        $history = fetchPatientHistory($db, $row['patient_no'], $is_super_admin, $caller_branch, $is_patient);
        renderPatientPdf($history, "Patient_History_{$row['patient_no']}");
        break;

    case 'xlsx_record':
        $rec = decryptRecord($row);
        $rec['doses'] = fetchDoses($db, $recordId);
        renderPatientXlsx([$rec], "Vaccination_Record_{$rec['patient_no']}");
        break;

    case 'xlsx_patient':
        $history = fetchPatientHistory($db, $row['patient_no'], $is_super_admin, $caller_branch, $is_patient);
        renderPatientXlsx($history, "Patient_History_{$row['patient_no']}");
        break;
}

// ══════════════════════════════════════════════════════════════════════════
// PDF renderer — one page per record, formatted like a clinical form
// ══════════════════════════════════════════════════════════════════════════
function renderPatientPdf(array $records, string $filenameBase): void {
    $pdf = new TCPDF(PDF_PAGE_ORIENTATION, PDF_UNIT, 'A4', true, 'UTF-8', false);

    $pdf->SetCreator('iVAX Medical Solutions');
    $pdf->SetAuthor($_SESSION['username'] ?? 'Staff');
    $pdf->SetTitle($filenameBase);
    $pdf->setPrintHeader(false);
    $pdf->setPrintFooter(false);
    $pdf->SetMargins(15, 15, 15);
    $pdf->SetAutoPageBreak(true, 15);

    foreach ($records as $rec) {
        $pdf->AddPage();

        $pdf->SetFont('helvetica', 'B', 16);
        $pdf->Cell(0, 10, 'iVAX Medical Solutions - Anti-Rabies Vaccination Record', 0, 1, 'C');
        $pdf->SetFont('helvetica', '', 9);
        $pdf->Cell(0, 6, 'Generated ' . date('F j, Y g:i A'), 0, 1, 'C');
        $pdf->Ln(4);

        $pdf->SetFont('helvetica', 'B', 12);
        $pdf->Cell(0, 8, htmlspecialchars($rec['patient_name']) . '  (' . $rec['patient_no'] . ')', 0, 1);

        $rows = [
            ['Date of Birth', $rec['dob']], ['Gender', $rec['gender']],
            ['Contact', $rec['contact']], ['Address', $rec['address']],
            ['Email', $rec['email']],
            ['Initial Branch', $rec['initial_branch']], ['Transferred Branch', $rec['transferred_branch'] ?: '—'],
            ['Date of Exposure', $rec['date_exposure']], ['Place of Exposure', $rec['place_exposure']],
            ['Type of Exposure', $rec['type_exposure']], ['Source of Exposure', $rec['source_exposure']],
            ['Bite/Scratch Location', $rec['bite_location']],
            ['Exposure Category', $rec['exp_category']], ['Prophylaxis', $rec['pro_designation']],
            ['Record Status', $rec['record_status']], ['Animal Status (14 days)', $rec['animal_status']],
            ['Remarks', $rec['remarks'] ?: '—'],
        ];
        $html = '<table cellpadding="4" border="0">';
        foreach ($rows as [$label, $val]) {
            $html .= '<tr><td width="35%"><b>' . htmlspecialchars($label) . '</b></td>'
                   . '<td>' . htmlspecialchars((string)$val) . '</td></tr>';
        }
        $html .= '</table>';
        $pdf->writeHTML($html, true, false, true, false, '');

        $pdf->Ln(3);
        $pdf->SetFont('helvetica', 'B', 11);
        $pdf->Cell(0, 7, 'Anti-Rabies Vaccination Track', 0, 1);
        $doseHtml = '<table cellpadding="4" border="1">'
                  . '<tr style="background-color:#f1f3f5;"><th><b>Dose</b></th><th><b>Date</b></th>'
                  . '<th><b>Brand</b></th><th><b>Site</b></th></tr>';
        foreach (['Day 0', 'Day 3', 'Day 7', 'Day 21/28'] as $label) {
            $d = $rec['doses'][$label] ?? [];
            $doseHtml .= '<tr><td>' . $label . '</td>'
                       . '<td>' . htmlspecialchars($d['date']  ?? '' ?: '—') . '</td>'
                       . '<td>' . htmlspecialchars($d['brand'] ?? '' ?: '—') . '</td>'
                       . '<td>' . htmlspecialchars($d['site']  ?? '' ?: '—') . '</td></tr>';
        }
        $doseHtml .= '</table>';
        $pdf->writeHTML($doseHtml, true, false, true, false, '');

        if ($rec['exp_category'] === 'III') {
            $pdf->Ln(3);
            $pdf->SetFont('helvetica', 'B', 11);
            $pdf->Cell(0, 7, 'Rabies Immune Globulin (RIG)', 0, 1);
            $rigHtml = '<table cellpadding="4" border="0">'
                . '<tr><td width="35%"><b>Type</b></td><td>' . htmlspecialchars($rec['rig_type'] ?: '—') . '</td></tr>'
                . '<tr><td><b>Dosage</b></td><td>' . htmlspecialchars($rec['erig_dosage'] ?: '—') . '</td></tr>'
                . '<tr><td><b>Administered By</b></td><td>' . htmlspecialchars($rec['rig_administered_by'] ?: '—') . '</td></tr>'
                . '<tr><td><b>Wound Infiltration</b></td><td>' . ($rec['wound_infilt'] ? 'Yes' : 'No') . '</td></tr>'
                . '<tr><td><b>Weight-based</b></td><td>' . ($rec['weight_based'] ? 'Yes' : 'No') . '</td></tr>'
                . '</table>';
            $pdf->writeHTML($rigHtml, true, false, true, false, '');
        }
    }

    $pdf->Output($filenameBase . '.pdf', 'D'); // 'D' = force browser download
    exit;
}

// ══════════════════════════════════════════════════════════════════════════
// Excel renderer — one row per record, all fields flattened for data work
// ══════════════════════════════════════════════════════════════════════════
function renderPatientXlsx(array $records, string $filenameBase): void {
    $spreadsheet = new Spreadsheet();
    $sheet = $spreadsheet->getActiveSheet();
    $sheet->setTitle('Patient Records');

    $headers = [
        'Patient No.', 'Patient Name', 'DOB', 'Gender', 'Contact', 'Address', 'Email',
        'Initial Branch', 'Transferred Branch', 'Date of Exposure', 'Place of Exposure',
        'Type of Exposure', 'Source of Exposure', 'Bite Location',
        'Exposure Category', 'Prophylaxis', 'Record Status', 'Animal Status',
        'Day 0 Date', 'Day 0 Brand', 'Day 0 Site',
        'Day 3 Date', 'Day 3 Brand', 'Day 3 Site',
        'Day 7 Date', 'Day 7 Brand', 'Day 7 Site',
        'Day 21/28 Date', 'Day 21/28 Brand', 'Day 21/28 Site',
        'RIG Type', 'RIG Dosage', 'RIG Administered By',
        'Remarks', 'Created At',
    ];
    $sheet->fromArray($headers, null, 'A1');
    $lastCol = $sheet->getHighestColumn();
    $sheet->getStyle("A1:{$lastCol}1")->getFont()->setBold(true);
    $sheet->getStyle("A1:{$lastCol}1")->getFill()
          ->setFillType(Fill::FILL_SOLID)->getStartColor()->setRGB('E9ECEF');

    $r = 2;
    foreach ($records as $rec) {
        $d0  = $rec['doses']['Day 0']     ?? [];
        $d3  = $rec['doses']['Day 3']     ?? [];
        $d7  = $rec['doses']['Day 7']     ?? [];
        $d21 = $rec['doses']['Day 21/28'] ?? [];

        $sheet->fromArray([
            $rec['patient_no'], $rec['patient_name'], $rec['dob'], $rec['gender'],
            $rec['contact'], $rec['address'], $rec['email'],
            $rec['initial_branch'], $rec['transferred_branch'],
            $rec['date_exposure'], $rec['place_exposure'], $rec['type_exposure'],
            $rec['source_exposure'], $rec['bite_location'],
            $rec['exp_category'], $rec['pro_designation'], $rec['record_status'], $rec['animal_status'],
            $d0['date']  ?? '', $d0['brand']  ?? '', $d0['site']  ?? '',
            $d3['date']  ?? '', $d3['brand']  ?? '', $d3['site']  ?? '',
            $d7['date']  ?? '', $d7['brand']  ?? '', $d7['site']  ?? '',
            $d21['date'] ?? '', $d21['brand'] ?? '', $d21['site'] ?? '',
            $rec['rig_type'], $rec['erig_dosage'], $rec['rig_administered_by'],
            $rec['remarks'], $rec['created_at'],
        ], null, 'A' . $r);
        $r++;
    }

    foreach (range('A', $lastCol) as $col) {
        $sheet->getColumnDimension($col)->setAutoSize(true);
    }

    header('Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    header('Content-Disposition: attachment;filename="' . $filenameBase . '.xlsx"');
    header('Cache-Control: max-age=0');

    (new Xlsx($spreadsheet))->save('php://output');
    exit;
}