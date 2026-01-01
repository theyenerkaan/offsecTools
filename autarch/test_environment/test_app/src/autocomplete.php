<?php
/**
 * Vulnerable Autocomplete Endpoint
 * 
 * Vulnerability: LIKE-based SQL injection
 * Type: LIKE clause injection
 */

header('Content-Type: application/json');

$pdo = new PDO('sqlite::memory:');

$pdo->exec("CREATE TABLE items (
    id INTEGER PRIMARY KEY,
    title TEXT,
    description TEXT
)");

$pdo->exec("INSERT INTO items VALUES (1, 'Test Item', 'Description 1')");
$pdo->exec("INSERT INTO items VALUES (2, 'Testing Tools', 'Description 2')");
$pdo->exec("INSERT INTO items VALUES (3, 'Production Data', 'Description 3')");

// VULNERABLE: LIKE clause with user input
$query_param = $_GET['query'] ?? 'test';

// Vulnerable LIKE injection
$query = "SELECT * FROM items WHERE title LIKE '%$query_param%'";

try {
    $result = $pdo->query($query);
    
    if ($result) {
        $items = $result->fetchAll(PDO::FETCH_ASSOC);
        
        echo json_encode([
            'success' => true,
            'query' => $query,
            'matches' => count($items),
            'data' => $items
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
