<?php
// config/env.php
// Loads .env into $_ENV and getenv() — no third-party libraries required.
// Include this ONCE, at the very top of your bootstrap/index.php.

function loadEnv(string $path): void {
    if (!is_file($path)) {
        throw new RuntimeException(".env file not found at: $path");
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
}

// ── Load the file ────────────────────────────────────────────────────────────
// Assumes .env lives one directory above config/
loadEnv(dirname(__DIR__) . '/../.env');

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