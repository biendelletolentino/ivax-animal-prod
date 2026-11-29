<?php
// scripts/encrypt_existing_data.php
// One-time back-fill: reads *_plain columns, writes AES-256-GCM ciphertext
// and blind-index hashes into the new encrypted columns.
//
// Run from CLI ONLY (never expose via web):
//   php scripts/encrypt_existing_data.php
//
// Requirements:
//   1. Run migration_add_encryption.sql first (adds *_plain and new columns).
//   2. APP_ENCRYPTION_KEY and APP_BLIND_INDEX_KEY set in .env.

declare(strict_types=1);

// ── Bootstrap ────────────────────────────────────────────────────────────────
require_once __DIR__ . '/../config/env.php';
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/encryption.php';
require_once __DIR__ . '/../config/blind_index.php';

if (php_sapi_name() !== 'cli') {
    http_response_code(403);
    exit('This script must be run from the command line.');
}

$db = getDBConnection();

// ── Helpers ──────────────────────────────────────────────────────────────────

function encRow(mysqli $db, string $table, string $idCol, array $fields, array $indexFields = []): void
{
    $plainCols  = implode(', ', array_map(fn($f) => "{$f}_plain", $fields));
    $result     = $db->query("SELECT {$idCol}, {$plainCols} FROM {$table}");

    if (!$result) {
        echo "[ERROR] Could not read {$table}: " . $db->error . PHP_EOL;
        return;
    }

    $updated = 0;
    $skipped = 0;

    while ($row = $result->fetch_assoc()) {
        $id = $row[$idCol];

        $setParts  = [];
        $bindTypes = '';
        $bindVals  = [];

        foreach ($fields as $field) {
            $plain = $row["{$field}_plain"] ?? '';

            if ($plain === '') {
                $skipped++;
                continue 2;  // skip entire row if any field is blank
            }

            $enc = Encryption::encrypt($plain);
            $setParts[]  = "{$field} = ?";
            $bindTypes  .= 's';
            $bindVals[]  = $enc;

            if (in_array($field, $indexFields, true)) {
                $setParts[]  = "{$field}_idx = ?";
                $bindTypes  .= 's';
                $bindVals[]  = BlindIndex::of($plain, $field);
            }
        }

        if (empty($setParts)) {
            continue;
        }

        $sql  = "UPDATE {$table} SET " . implode(', ', $setParts) . " WHERE {$idCol} = ?";
        $bindTypes .= 's';
        $bindVals[] = $id;

        $stmt = $db->prepare($sql);
        $stmt->bind_param($bindTypes, ...$bindVals);

        if (!$stmt->execute()) {
            echo "[ERROR] Update failed for {$table} id={$id}: " . $stmt->error . PHP_EOL;
        } else {
            $updated++;
        }
        $stmt->close();
    }

    echo "[{$table}] Updated: {$updated}, Skipped (blank): {$skipped}" . PHP_EOL;
}

// ── Run back-fill ─────────────────────────────────────────────────────────────

echo '── iVAX Encryption Back-fill ────────────────────────────' . PHP_EOL;

encRow(
    db:           $db,
    table:        'admin',
    idCol:        'id',
    fields:       ['contact', 'branch'],
    indexFields:  ['contact'],
);

encRow(
    db:           $db,
    table:        'staff',
    idCol:        'id',
    fields:       ['contact', 'branch'],
    indexFields:  ['contact'],
);

encRow(
    db:           $db,
    table:        'patient',
    idCol:        'id',
    fields:       ['contact', 'address', 'birthdate', 'full_name'],
    indexFields:  ['contact', 'full_name'],
);

echo '── Done. Verify rows, then drop the *_plain columns. ────' . PHP_EOL;
echo 'SQL to clean up (from migration_add_encryption.sql comments):' . PHP_EOL;
echo '  ALTER TABLE admin   DROP COLUMN contact_plain, DROP COLUMN branch_plain;' . PHP_EOL;
echo '  ALTER TABLE staff   DROP COLUMN contact_plain, DROP COLUMN branch_plain;' . PHP_EOL;
echo '  ALTER TABLE patient DROP COLUMN contact_plain, address_plain, birthdate_plain, full_name_plain;' . PHP_EOL;