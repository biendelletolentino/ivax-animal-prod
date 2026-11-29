<?php
// migrations/seed.php — Run once: php migrations/seed.php
// Inserts default accounts with AES-256-GCM encrypted PII fields.

declare(strict_types=1);

/** @phpstan-type Encryption class */
/** @phpstan-type BlindIndex class */

require_once __DIR__ . '/../config/env.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/blind_index.php';

if (php_sapi_name() !== 'cli') {
    http_response_code(403);
    exit('Run from CLI only: php migrations/seed.php' . PHP_EOL);
}

$conn = getDBConnection();

// ── Helpers ───────────────────────────────────────────────────────────────────

function generateId(string $prefix): string
{
    $p1 = str_pad((string) random_int(1000, 9999), 4, '0', STR_PAD_LEFT);
    $p2 = str_pad((string) random_int(1000, 9999), 4, '0', STR_PAD_LEFT);
    $p3 = str_pad((string) random_int(1000, 9999), 4, '0', STR_PAD_LEFT);
    return "$prefix-$p1-$p2-$p3";
}

function generateUUID(): string
{
    return sprintf(
        '%04x%04x-%04x-%04x-%04x-%04x%04x%04x',
        random_int(0, 0xffff), random_int(0, 0xffff),
        random_int(0, 0xffff),
        random_int(0, 0x0fff) | 0x4000,
        random_int(0, 0x3fff) | 0x8000,
        random_int(0, 0xffff), random_int(0, 0xffff), random_int(0, 0xffff)
    );
}

function uniqueId(mysqli $conn, string $table, string $idCol, string $prefix): string
{
    do {
        $id   = generateId($prefix);
        $stmt = $conn->prepare("SELECT 1 FROM `$table` WHERE `$idCol` = ?");
        $stmt->bind_param('s', $id);
        $stmt->execute();
        $stmt->store_result();
        $exists = $stmt->num_rows > 0;
        $stmt->close();
    } while ($exists);

    return $id;
}

// ── Seed accounts ─────────────────────────────────────────────────────────────

$accounts = [

    'admin' => [
        'table'     => 'admin',
        'id_col'    => 'admin_id',
        'prefix'    => 'ADMIN',
        'username'  => 'admin',
        'password'  => 'Admin@1234',
        'full_name' => 'Diwata Pares',
        'branch'    => 'Las Piñas',
        'contact'   => '+63 917 555 1234',
    ],

    'super_admin' => [
        'table'     => 'admin',
        'id_col'    => 'admin_id',
        'prefix'    => 'S-ADMIN',
        'fixed_id'  => 'S-ADMIN-2022-2026-1011',
        'username'  => 'superadmin',
        'password'  => 'SuperAdmin@1234',
        'full_name' => 'Super Admin',
        'branch'    => '-',
        'contact'   => '-',
    ],

    'staff' => [
        'table'     => 'staff',
        'id_col'    => 'staff_id',
        'prefix'    => 'STAFF',
        'username'  => 'staff1',
        'password'  => 'Staff@1234',
        'full_name' => 'Maria Makiling',
        'branch'    => 'Caloocan South',
        'contact'   => '+63 918 555 5678',
    ],

    'patient' => [
        'table'     => 'patient',
        'id_col'    => 'patient_id',
        'prefix'    => 'PATIENT',
        'username'  => 'patient1',
        'password'  => 'Patient@1234',
        'full_name' => 'Juan dela Cruz',
        'birthdate' => '1990-05-15',
        'gender'    => 'Male',
        'contact'   => '+63 921 535 1234',
        'address'   => 'Quezon City, Metro Manila',
    ],

];

// ── Insert loop ───────────────────────────────────────────────────────────────

foreach ($accounts as $key => $row) {
    $table  = $row['table'];
    $idCol  = $row['id_col'];
    $prefix = $row['prefix'];

    $uuid = generateUUID();
    $id   = $row['fixed_id'] ?? uniqueId($conn, $table, $idCol, $prefix);
    $hash = password_hash($row['password'], PASSWORD_BCRYPT, ['cost' => 12]);

    if ($table === 'admin' || $table === 'staff') {

        $encFullName    = Encryption::encrypt($row['full_name']);
        $fullNameIdx    = BlindIndex::of($row['full_name'], 'full_name');
        $encBranch      = Encryption::encrypt($row['branch']);
        $encContact     = Encryption::encrypt($row['contact']);
        $contactIdx     = BlindIndex::of($row['contact'], 'contact');

        $sql = "
            INSERT INTO `$table`
                (id, `$idCol`, username, password,
                 full_name, full_name_idx,
                 branch, contact, contact_idx)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE
                full_name     = VALUES(full_name),
                full_name_idx = VALUES(full_name_idx),
                branch        = VALUES(branch),
                contact       = VALUES(contact),
                contact_idx   = VALUES(contact_idx)
        ";

        $stmt = $conn->prepare($sql);
        $stmt->bind_param(
            'sssssssss',
            $uuid, $id, $row['username'], $hash,
            $encFullName, $fullNameIdx,
            $encBranch, $encContact, $contactIdx
        );

    } else {
        // patient
        $encFullName    = Encryption::encrypt($row['full_name']);
        $fullNameIdx    = BlindIndex::of($row['full_name'], 'full_name');
        $encBirthdate   = Encryption::encrypt($row['birthdate']);
        $encContact     = Encryption::encrypt($row['contact']);
        $contactIdx     = BlindIndex::of($row['contact'], 'contact');
        $encAddress     = Encryption::encrypt($row['address']);

        $sql = "
            INSERT INTO `$table`
                (id, `$idCol`, username, password,
                 full_name, full_name_idx,
                 birthdate, gender,
                 contact, contact_idx,
                 address)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE
                full_name     = VALUES(full_name),
                full_name_idx = VALUES(full_name_idx),
                birthdate     = VALUES(birthdate),
                gender        = VALUES(gender),
                contact       = VALUES(contact),
                contact_idx   = VALUES(contact_idx),
                address       = VALUES(address)
        ";

        $stmt = $conn->prepare($sql);
        $stmt->bind_param(
            'sssssssssss',
            $uuid, $id, $row['username'], $hash,
            $encFullName, $fullNameIdx,
            $encBirthdate, $row['gender'],
            $encContact, $contactIdx,
            $encAddress
        );
    }

    if ($stmt->execute()) {
        echo "[OK]  {$row['username']} → {$idCol}: {$id}\n";
    } else {
        echo "[ERR] {$row['username']}: " . $stmt->error . "\n";
    }

    $stmt->close();
}

$conn->close();
echo "\nSeeding complete.\n";