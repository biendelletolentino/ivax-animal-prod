<?php
// ivax_auth/auth/upload-profile.php
session_start();
require_once __DIR__ . '/../config/db.php';

header('Content-Type: application/json');

$allowed_types = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];

if (
    !isset($_FILES['profile_image']) ||
    $_FILES['profile_image']['error'] !== UPLOAD_ERR_OK
) {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'No file received']);
    exit;
}

$file     = $_FILES['profile_image'];
$mimeType = mime_content_type($file['tmp_name']);

if (!in_array($mimeType, $allowed_types)) {
    http_response_code(415);
    echo json_encode([
        'success' => false,
        'error'   => 'Unsupported image format. Please use JPG, PNG, or WebP. iPhone users: go to Settings → Camera → Formats → Most Compatible.'
    ]);
    exit;
}

$uploadDir = __DIR__ . '/../uploads/';
if (!is_dir($uploadDir)) {
    mkdir($uploadDir, 0755, true);
}

// Delete physical file
if (!empty($_SESSION['profile_image'])) {
    $filePath = __DIR__ . '/../uploads/' . basename($_SESSION['profile_image']);
    if (file_exists($filePath)) {
        unlink($filePath);
    }
}

// ── Convert to WebP ───────────────────────────────────────────────────────────
$fileName = uniqid() . '.webp';
$destPath = $uploadDir . $fileName;

// Load source image into GD based on its MIME type
$sourceImage = match($mimeType) {
    'image/jpeg' => imagecreatefromjpeg($file['tmp_name']),
    'image/png'  => imagecreatefrompng($file['tmp_name']),
    'image/gif'  => imagecreatefromgif($file['tmp_name']),
    'image/webp' => imagecreatefromwebp($file['tmp_name']),
    default      => null,
};

if (!$sourceImage) {
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'Failed to process image']);
    exit;
}

// Preserve transparency for PNG and GIF
if (in_array($mimeType, ['image/png', 'image/gif'])) {
    imagepalettetotruecolor($sourceImage);
    imagealphablending($sourceImage, true);
    imagesavealpha($sourceImage, true);
}

//  fix portrait photo taken on a phone can appear sideways
if ($mimeType === 'image/jpeg' && function_exists('exif_read_data')) {
    $exif = @exif_read_data($file['tmp_name']);
    $orientation = $exif['Orientation'] ?? 1;

    $sourceImage = match($orientation) {
        3 => imagerotate($sourceImage, 180, 0),
        6 => imagerotate($sourceImage, -90, 0),
        8 => imagerotate($sourceImage, 90, 0),
        default => $sourceImage,
    };
}

// Save as WebP — quality 85 (good balance of size vs clarity)
$converted = imagewebp($sourceImage, $destPath, 85);
imagedestroy($sourceImage); // free memory

if (!$converted) {
    http_response_code(500);
    echo json_encode(['success' => false, 'error' => 'WebP conversion failed']);
    exit;
}
// ─────────────────────────────────────────────────────────────────────────────

$imagePath = 'ivax_auth/uploads/' . $fileName;

// ── Save to DB ────────────────────────────────────────────────────────────────
$userId = $_SESSION['id']   ?? null;
$role   = $_SESSION['role'] ?? null;

$tableMap = [
    'Admin'   => 'admin',
    'Staff'   => 'staff',
    'Patient' => 'patient',
];

if (!$userId || !isset($tableMap[$role])) {
    http_response_code(403);
    echo json_encode(['success' => false, 'error' => 'Not authenticated']);
    exit;
}

$table = $tableMap[$role];
$conn  = getDBConnection();

$stmt = $conn->prepare("UPDATE {$table} SET profile_image = ? WHERE id = ?");
$stmt->bind_param('ss', $imagePath, $userId);
$stmt->execute();
$stmt->close();
$conn->close();
// ─────────────────────────────────────────────────────────────────────────────

$_SESSION['profile_image'] = $imagePath;

http_response_code(200);
echo json_encode(['success' => true]);