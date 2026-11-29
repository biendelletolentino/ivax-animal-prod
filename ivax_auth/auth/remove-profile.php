<?php
// ivax_auth/auth/remove-profile.php
session_start();
require_once __DIR__ . '/../config/db.php';

header('Content-Type: application/json');

$data = json_decode(file_get_contents('php://input'), true);

if (!isset($data['action']) || $data['action'] !== 'remove') {
    http_response_code(400);
    echo json_encode(['success' => false, 'error' => 'Invalid action']);
    exit;
}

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

// Delete physical file
if (!empty($_SESSION['profile_image'])) {
    $filePath = __DIR__ . '/../../' . str_replace('ivax_auth/', '', $_SESSION['profile_image']);
    if (file_exists($filePath)) {
        unlink($filePath);
    }
}

// Delete physical file
if (!empty($_SESSION['profile_image'])) {
    $filePath = __DIR__ . '/../uploads/' . basename($_SESSION['profile_image']);
    if (file_exists($filePath)) {
        unlink($filePath);
    }
}

// Clear in DB
$table = $tableMap[$role];
$conn  = getDBConnection();

$stmt = $conn->prepare("UPDATE {$table} SET profile_image = NULL WHERE id = ?");
$stmt->bind_param('s', $userId);
$stmt->execute();
$stmt->close();
$conn->close();

// Clear in session
unset($_SESSION['profile_image']);

http_response_code(200);
echo json_encode(['success' => true]);