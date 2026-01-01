<?php
/**
 * Vulnerable Search Endpoint
 * 
 * Vulnerability: String-based SQL injection with quotes
 * Type: String parameter SQL injection
 */

header('Content-Type: application/json');

$pdo = new PDO('sqlite::memory:');

$pdo->exec("CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT,
    email TEXT,
    role TEXT
)");

$pdo->exec("INSERT INTO users VALUES (1, 'admin', 'admin@test.com', 'administrator')");
$pdo->exec("INSERT INTO users VALUES (2, 'john', 'john@test.com', 'user')");
$pdo->exec("INSERT INTO users VALUES (3, 'jane', 'jane@test.com', 'moderator')");

// VULNERABLE: String concatenation in WHERE clause
$name = $_GET['name'] ?? 'admin';

// Vulnerable query - single quotes needed for injection
$query = "SELECT * FROM users WHERE username = '$name'";

try {
    $result = $pdo->query($query);
    
    if ($result) {
        $users = $result->fetchAll(PDO::FETCH_ASSOC);
        
        echo json_encode([
            'success' => true,
            'query' => $query,
            'results' => count($users),
            'data' => $users
        ], JSON_PRETTY_PRINT);
    } else {
        echo json_encode([
            'success' => false,
            'error' => 'Query failed',
            'query' => $query
        ], JSON_PRETTY_PRINT);
    }
} catch (Exception $e) {
    echo json_encode([
        'success' => false,
        'error' => $e->getMessage(),
        'query' => $query
    ], JSON_PRETTY_PRINT);
}
?>
