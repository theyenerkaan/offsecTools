<?php
/**
 * Vulnerable Products Endpoint
 * 
 * Vulnerability: Multiple injectable parameters
 * Type: Multi-parameter SQL injection
 */

header('Content-Type: application/json');

$pdo = new PDO('sqlite::memory:');

$pdo->exec("CREATE TABLE products (
    id INTEGER PRIMARY KEY,
    name TEXT,
    category TEXT,
    price REAL
)");

$pdo->exec("INSERT INTO products VALUES (1, 'Laptop', 'electronics', 999.99)");
$pdo->exec("INSERT INTO products VALUES (2, 'Phone', 'electronics', 699.99)");
$pdo->exec("INSERT INTO products VALUES (3, 'Desk', 'furniture', 299.99)");
$pdo->exec("INSERT INTO products VALUES (4, 'Chair', 'furniture', 199.99)");

// VULNERABLE: Both parameters are injectable
$category = $_GET['category'] ?? 'electronics';
$sort = $_GET['sort'] ?? 'price';

// Both category and sort are vulnerable
$query = "SELECT * FROM products WHERE category = '$category' ORDER BY $sort";

try {
    $result = $pdo->query($query);
    
    if ($result) {
        $products = $result->fetchAll(PDO::FETCH_ASSOC);
        
        echo json_encode([
            'success' => true,
            'query' => $query,
            'count' => count($products),
            'data' => $products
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
