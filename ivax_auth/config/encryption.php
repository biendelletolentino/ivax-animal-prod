<?php
// config/encryption.php
// AES-256-GCM authenticated encryption service.
//
// WHY GCM over CBC:
//   - GCM produces an authentication tag → detects ciphertext tampering
//   - CBC alone provides no integrity guarantee (padding-oracle vulnerable)
//   - No need for a separate HMAC step
//
// WIRE FORMAT (all base64url-encoded, dot-separated):
//   <iv_b64>.<tag_b64>.<ciphertext_b64>
//
// Usage:
//   $enc  = Encryption::encrypt('sensitive value');
//   $plain = Encryption::decrypt($enc);           // original string
//   $plain = Encryption::decrypt('garbage');      // returns null  (tampered / wrong key)

declare(strict_types=1);

class Encryption
{
    private const CIPHER    = 'aes-256-gcm';
    private const IV_BYTES  = 12;   // GCM standard: 96-bit IV
    private const TAG_BYTES = 16;   // GCM authentication tag length

    // ── Key retrieval ────────────────────────────────────────────────────────

    /**
     * Returns the raw 32-byte key derived from APP_ENCRYPTION_KEY in .env.
     * Uses HKDF so you can store a human-readable secret and still get
     * a cryptographically uniform key.
     *
     * @throws RuntimeException if the env variable is missing or too short.
     */
    private static function getKey(): string
    {
        $secret = env('APP_ENCRYPTION_KEY', '');

        if (!is_string($secret) || strlen($secret) < 32) {
            throw new RuntimeException(
                'APP_ENCRYPTION_KEY must be set in .env and at least 32 characters long. ' .
                'Run: php artisan key:generate  — or generate one with: ' .
                'php -r "echo base64_encode(random_bytes(32)), PHP_EOL;"'
            );
        }

        // HKDF-SHA-256 → 32-byte key (PHP 7.1+)
        return hash_hkdf('sha256', $secret, 32, 'ivax-aes-256-gcm');
    }

    // ── Public API ───────────────────────────────────────────────────────────

    /**
     * Encrypt a plaintext string.
     *
     * @param  string $plaintext  The value to protect (e.g. a phone number).
     * @return string             Dot-separated base64url token (IV.TAG.CIPHERTEXT).
     * @throws RuntimeException   On OpenSSL failure.
     */
    public static function encrypt(string $plaintext): string
    {
        $key = self::getKey();
        $iv  = random_bytes(self::IV_BYTES);
        $tag = '';   // will be filled by openssl_encrypt

        $ciphertext = openssl_encrypt(
            $plaintext,
            self::CIPHER,
            $key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,                   // output parameter
            '',                     // additional authenticated data (AAD) — empty here
            self::TAG_BYTES
        );

        if ($ciphertext === false) {
            throw new RuntimeException('Encryption failed: ' . openssl_error_string());
        }

        // Pack as base64url (URL-safe, no padding issues in DB / URLs)
        return implode('.', [
            self::b64Encode($iv),
            self::b64Encode($tag),
            self::b64Encode($ciphertext),
        ]);
    }

    /**
     * Decrypt a token produced by encrypt().
     *
     * @param  string|null $token  The stored encrypted value.
     * @return string|null         Original plaintext, or null if invalid/tampered.
     */
    public static function decrypt(?string $token): ?string
    {
        if ($token === null || $token === '') {
            return null;
        }

        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;   // Not a valid token — don't throw; just return null
        }

        [$ivB64, $tagB64, $ciphertextB64] = $parts;

        $iv         = self::b64Decode($ivB64);
        $tag        = self::b64Decode($tagB64);
        $ciphertext = self::b64Decode($ciphertextB64);

        // Any decode failure produces false
        if ($iv === false || $tag === false || $ciphertext === false) {
            return null;
        }

        // Constant-time length checks before handing to OpenSSL
        if (strlen($iv) !== self::IV_BYTES || strlen($tag) !== self::TAG_BYTES) {
            return null;
        }

        $key = self::getKey();

        $plaintext = openssl_decrypt(
            $ciphertext,
            self::CIPHER,
            $key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag
        );

        // openssl_decrypt returns false when the tag does not verify
        // (i.e. ciphertext was tampered with or key is wrong)
        return $plaintext === false ? null : $plaintext;
    }

    /**
     * Re-encrypt a value with the current key.
     * Useful during key rotation: decrypt with the old key, re-encrypt with new.
     * Pass $oldKey as the raw ENV value of the previous key.
     */
    public static function reEncrypt(string $token, string $oldKeySecret): ?string
    {
        // Temporarily swap the key
        $oldKey = hash_hkdf('sha256', $oldKeySecret, 32, 'ivax-aes-256-gcm');

        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }

        [$ivB64, $tagB64, $ciphertextB64] = $parts;

        $iv         = self::b64Decode($ivB64);
        $tag        = self::b64Decode($tagB64);
        $ciphertext = self::b64Decode($ciphertextB64);

        if ($iv === false || $tag === false || $ciphertext === false) {
            return null;
        }

        $plaintext = openssl_decrypt(
            $ciphertext,
            self::CIPHER,
            $oldKey,
            OPENSSL_RAW_DATA,
            $iv,
            $tag
        );

        if ($plaintext === false) {
            return null;
        }

        return self::encrypt($plaintext);  // uses current key from env
    }

    // ── Internal helpers ─────────────────────────────────────────────────────

    /** Base64URL encode (RFC 4648 §5) — no padding, URL-safe. */
    private static function b64Encode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /** Base64URL decode — returns false on invalid input (not an exception). */
    private static function b64Decode(string $data): string|false
    {
        // Restore standard base64 characters and add padding
        $padded = strtr($data, '-_', '+/');
        $mod    = strlen($padded) % 4;
        if ($mod !== 0) {
            $padded .= str_repeat('=', 4 - $mod);
        }
        return base64_decode($padded, strict: true);
    }
}