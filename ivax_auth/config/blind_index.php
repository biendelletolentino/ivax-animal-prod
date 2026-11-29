<?php
// config/blind_index.php
// Blind-index helper for searching AES-256-GCM encrypted fields.
//
// Problem:
//   AES-GCM is non-deterministic (same plaintext → different ciphertext each time
//   due to random IV), so you can't do WHERE contact = encrypt('09171234567').
//
// Solution — blind index:
//   Store a separate HMAC-SHA-256 of the plaintext alongside the ciphertext.
//   Search by that hash instead.  The hash is keyed, so it's not a simple
//   rainbow-table target.
//
// Schema addition (run migration_add_blind_indexes.sql):
//   ALTER TABLE staff ADD COLUMN contact_idx CHAR(64) AFTER contact;
//   ALTER TABLE admin ADD COLUMN contact_idx CHAR(64) AFTER contact;
//   ALTER TABLE patient ADD COLUMN contact_idx CHAR(64) AFTER contact;
//
// Usage:
//   // On insert / update:
//   $enc   = Encryption::encrypt($contact);
//   $idx   = BlindIndex::of($contact, 'contact');
//
//   // On search:
//   $idx   = BlindIndex::of($_GET['q'], 'contact');
//   $sql   = "SELECT * FROM staff WHERE contact_idx = ?";

declare(strict_types=1);

class BlindIndex
{
    /**
     * Generate a keyed blind index for a plaintext field.
     *
     * @param  string $plaintext  The raw value (e.g. '09171234567').
     * @param  string $context    A field-unique label so contact_idx ≠ name_idx.
     * @return string             64-char lowercase hex HMAC-SHA-256 digest.
     */
    public static function of(string $plaintext, string $context = 'field'): string
    {
        $secret = env('APP_BLIND_INDEX_KEY', '');

        if (!is_string($secret) || strlen($secret) < 32) {
            throw new RuntimeException(
                'APP_BLIND_INDEX_KEY must be set in .env and at least 32 characters long.'
            );
        }

        // Normalize before hashing so "09171234567" and " 09171234567 " match
        $normalized = mb_strtolower(trim($plaintext), 'UTF-8');

        // Domain-separate per field to avoid cross-field index collisions
        $key = hash_hmac('sha256', $context, $secret, binary: true);

        return hash_hmac('sha256', $normalized, $key);
    }

    /**
     * Convenience: search a single table column by blind index.
     * Returns the prepared WHERE clause fragment and the bound value.
     *
     * Example:
     *   [$col, $val] = BlindIndex::searchClause('contact');
     *   $stmt = $db->prepare("SELECT * FROM staff WHERE $col = ?");
     *   $stmt->bind_param('s', $val);
     */
    public static function searchClause(string $field, string $value): array
    {
        return ["{$field}_idx", self::of($value, $field)];
    }
}