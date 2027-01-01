<?php
declare(strict_types=1);

header('Content-Type: text/html; charset=utf-8');
$dsn = sprintf('pgsql:host=%s;port=%s;dbname=%s', getenv('DB_HOST') ?: 'db', getenv('DB_PORT') ?: '5432', getenv('DB_NAME') ?: 'swarm_lab');
try {
    $pdo = new PDO($dsn, getenv('DB_USER') ?: 'swarm_lab', getenv('DB_PASSWORD') ?: 'swarm_lab_local_only', [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $stmt = $pdo->prepare('SELECT id, title, body FROM articles WHERE id = :id');
    $stmt->execute(['id' => $_GET['id'] ?? '1']);
    echo '<h1>Safe PostgreSQL control</h1>';
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        echo '<p>' . htmlspecialchars((string)$row['title'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</p>';
    }
} catch (Throwable $e) {
    http_response_code(503);
    echo '<h1>Lab unavailable</h1>';
}
