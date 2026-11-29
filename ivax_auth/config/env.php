<?php
// config/env.php
// Loads .env into $_ENV and getenv() — no third-party libraries required.
// Include this ONCE, at the very top of your bootstrap/index.php.
//
// Works in two modes:
//   1. Local / InfinityFree: reads a .env FILE (location below).
//   2. Render / Docker: reads real environment variables set in the
//      dashboard. A .env file is optional, so the app no longer crashes
//      when none exists.
// Real environment variables always win over values in the file.

function loadEnv(string $path): bool {
    if (!is_file($path) || !is_readable($path)) {
        return false;
    }

    $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);

    foreach ($lines as $line) {
        // Skip comment lines
        if (str_starts_with(ltrim($line), '#')) {
            continue;
        }

        // Must contain '='
        if (!str_contains($line, '=')) {
            continue;
        }

        [$key, $value] = explode('=', $line, 2);

        $key   = trim($key);
        $value = trim($value);

        // Strip inline comments:  VALUE=foo  # comment  ->  foo
        // NOTE: a value that itself contains '#' (e.g. a password) will be
        // cut here when it comes from a FILE. Avoid '#' in file-based values.
        if (str_contains($value, '#')) {
            $value = trim(explode('#', $value, 2)[0]);
        }

        // Strip surrounding quotes (single or double)
        if (
            (str_starts_with($value, '"') && str_ends_with($value, '"')) ||
            (str_starts_with($value, "'") && str_ends_with($value, "'"))
        ) {
            $value = substr($value, 1, -1);
        }

        // Don't overwrite values already set in the real environment
        if (!array_key_exists($key, $_ENV) && getenv($key) === false) {
            putenv("$key=$value");
            $_ENV[$key]    = $value;
            $_SERVER[$key] = $value;
        }
    }

    return true;
}

// ── Load the file (optional) ─────────────────────────────────────────────────
// 1) One directory ABOVE the project root (original location; not web-accessible)
// 2) /etc/secrets/.env  (Render "Secret File")
// The first one that exists is used. If none exist, we rely entirely on
// environment variables (Render dashboard).
$__envCandidates = [
    dirname(__DIR__) . '/../.env',
    '/etc/secrets/.env',
];

$__envLoaded = false;
foreach ($__envCandidates as $__envPath) {
    if (loadEnv($__envPath)) {
        $__envLoaded = true;
        break;
    }
}

if (!$__envLoaded && getenv('DB_HOST') === false) {
    error_log('env.php: no .env file found and DB_HOST is not set in the environment.');
}
unset($__envCandidates, $__envPath, $__envLoaded);

// ── Typed helpers ────────────────────────────────────────────────────────────

function env(string $key, mixed $default = null): mixed {
    $value = $_ENV[$key] ?? getenv($key);

    if ($value === false || $value === '') {
        return $default;
    }

    // Cast common boolean strings
    return match (strtolower((string) $value)) {
        'true',  '1', 'yes' => true,
        'false', '0', 'no'  => false,
        default              => $value,
    };
}