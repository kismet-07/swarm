<?php
declare(strict_types=1);

header('Content-Type: text/html; charset=utf-8');

$dsn = sprintf(
    'pgsql:host=%s;port=%s;dbname=%s',
    getenv('DB_HOST') ?: 'db',
    getenv('DB_PORT') ?: '5432',
    getenv('DB_NAME') ?: 'swarm_lab'
);

try {
    $pdo = new PDO($dsn, getenv('DB_USER') ?: 'swarm_lab', getenv('DB_PASSWORD') ?: 'swarm_lab_local_only', [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
} catch (Throwable $e) {
    http_response_code(503);
    echo '<h1>Lab database unavailable</h1>';
    exit;
}

$id = $_GET['id'] ?? '1';
if (!is_string($id) || strlen($id) > 512) {
    http_response_code(400);
    echo '<h1>Invalid id</h1>';
    exit;
}

/*
 * INTENTIONALLY VULNERABLE LAB ENDPOINT.
 * Never deploy this application outside an isolated local test environment.
 * The query is deliberately concatenated so SWARM can assess PostgreSQL SQLi.
 */
$sql = "SELECT id, title, body FROM articles WHERE id = '" . $id . "'";

try {
    $rows = $pdo->query($sql)->fetchAll();
    echo '<!doctype html><html><head><meta charset="utf-8"><title>SWARM PostgreSQL Lab</title></head><body>';
    echo '<h1>PostgreSQL SQLi Training Lab</h1>';
    foreach ($rows as $row) {
        echo '<article><h2>' . htmlspecialchars((string)$row['title'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</h2>';
        echo '<p>' . htmlspecialchars((string)$row['body'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</p></article>';
    }
    if (!$rows) {
        echo '<p>No records found.</p>';
    }
    echo '</body></html>';
} catch (Throwable $e) {
    // Deliberately generic to avoid disclosing database details in the lab UI.
    http_response_code(500);
    echo '<h1>Database query failed</h1>';
}
