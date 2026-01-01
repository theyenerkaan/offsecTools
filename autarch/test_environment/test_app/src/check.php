<?php
/**
 * Vulnerable Time-Based Blind SQLi Endpoint
 * 
 * Vulnerability: Time-based blind SQL injection
 * Type: No visible output, detection via response time
 */

header('Content-Type: application/json');

$pdo = new PDO('sqlite::memory:');

$pdo->exec("CREATE TABLE accounts (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE,
    active INTEGER
)");

$pdo->exec("INSERT INTO accounts VALUES (1, 'admin', 1)");
$pdo->exec("INSERT INTO accounts VALUES (2, 'user', 1)");
$pdo->exec("INSERT INTO accounts VALUES (3, 'disabled', 0)");

// VULNERABLE: Time-based blind SQL injection
$username = $_GET['username'] ?? 'admin';

// Vulnerable query - no output but timing can be detected
$query = "SELECT COUNT(*) FROM accounts WHERE username = '$username' AND active = 1";

try {
    $start = microtime(true);
    $result = $pdo->query($query);
    $count = $result->fetchColumn();
    $duration = microtime(true) - $start;
    
    // Generic response (doesn't reveal if user exists)
    // SQLMap can detect via time-based techniques
    echo json_encode([
        'success' => true,
        'message' => 'Check completed',
        'duration' => round($duration * 1000, 2) . 'ms'
    ], JSON_PRETTY_PRINT);
    
} catch (Exception $e) {
    echo json_encode([
        'success' => false,
        'error' => 'Check failed',
        'message' => 'An error occurred'
    ], JSON_PRETTY_PRINT);
}
?>
