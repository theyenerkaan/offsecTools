<?php
/**
 * Vulnerable User Lookup Endpoint
 * 
 * Vulnerability: Direct concatenation of user input in SQL query
 * Type: Classic numeric SQL injection
 */

header('Content-Type: application/json');

// Intentionally vulnerable database connection
$host = getenv('DB_HOST') ?: '127.0.0.1';
$db = getenv('DB_NAME') ?: 'testdb';
$user = getenv('DB_USER') ?: 'root';
$pass = getenv('DB_PASS') ?: '';

// Create in-memory SQLite database for testing
// This works without external MySQL
$pdo = new PDO('sqlite::memory:');

// Create test table
$pdo->exec("CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT,
    email TEXT,
    password TEXT
)");

// Insert test data
$pdo->exec("INSERT INTO users VALUES (1, 'admin', 'admin@test.com', 'admin123')");
$pdo->exec("INSERT INTO users VALUES (2, 'user', 'user@test.com', 'user123')");
$pdo->exec("INSERT INTO users VALUES (3, 'test', 'test@test.com', 'test123')");

// VULNERABLE: No input validation or parameterized queries
$id = $_GET['id'] ?? '1';

// Direct SQL injection vulnerability
$query = "SELECT * FROM users WHERE id = $id";

try {
    $result = $pdo->query($query);
    
    if ($result) {
        $users = $result->fetchAll(PDO::FETCH_ASSOC);
        
        echo json_encode([
            'success' => true,
            'query' => $query,  // Intentionally show query for testing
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
    // Error-based SQL injection - leaks error messages
    echo json_encode([
        'success' => false,
        'error' => $e->getMessage(),
        'query' => $query
    ], JSON_PRETTY_PRINT);
}
?>
