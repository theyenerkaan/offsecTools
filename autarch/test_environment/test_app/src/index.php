<!DOCTYPE html>
<html>
<head>
    <title>Vulnerable Test Application</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }
        .container { max-width: 800px; margin: 0 auto; background: white; padding: 20px; border-radius: 5px; }
        h1 { color: #d32f2f; }
        .endpoint { background: #efefef; padding: 15px; margin: 10px 0; border-left: 4px solid #d32f2f; }
        code { background: #333; color: #0f0; padding: 2px 5px; }
        .warning { background: #fff3cd; border: 1px solid #ffc107; padding: 10px; margin: 20px 0; }
    </style>
</head>
<body>
    <div class="container">
        <h1>⚠️ Intentionally Vulnerable Test Application</h1>
        
        <div class="warning">
            <strong>WARNING:</strong> This application contains intentional SQL injection vulnerabilities.
            Use ONLY for testing in isolated environments. Never expose to the internet!
        </div>
        
        <h2>Available Endpoints:</h2>
        
        <div class="endpoint">
            <h3>1. Basic SQL Injection (GET)</h3>
            <p><code>GET /user.php?id=1</code></p>
            <p>Classic SQL injection in numeric parameter</p>
            <a href="user.php?id=1">Test: /user.php?id=1</a>
        </div>
        
        <div class="endpoint">
            <h3>2. String-Based SQL Injection (GET)</h3>
            <p><code>GET /search.php?name=admin</code></p>
            <p>SQL injection in string parameter with quotes</p>
            <a href="search.php?name=admin">Test: /search.php?name=admin</a>
        </div>
        
        <div class="endpoint">
            <h3>3. Multiple Parameters</h3>
            <p><code>GET /products.php?category=electronics&sort=price</code></p>
            <p>Multiple injectable parameters</p>
            <a href="products.php?category=electronics&sort=price">Test: /products.php?category=electronics&sort=price</a>
        </div>
        
        <div class="endpoint">
            <h3>4. LIKE-Based Injection</h3>
            <p><code>GET /autocomplete.php?query=test</code></p>
            <p>SQL injection in LIKE clause</p>
            <a href="autocomplete.php?query=test">Test: /autocomplete.php?query=test</a>
        </div>
        
        <div class="endpoint">
            <h3>5. Time-Based Blind SQLi</h3>
            <p><code>GET /check.php?username=admin</code></p>
            <p>Time-based blind SQL injection (no visible output)</p>
            <a href="check.php?username=admin">Test: /check.php?username=admin</a>
        </div>
        
        <h2>Testing Instructions:</h2>
        <ol>
            <li>Use the tool to scan: <code>python3 sqli_recon.py -u "http://localhost:8081/user.php?id=1"</code></li>
            <li>Or scan all endpoints: <code>python3 sqli_recon.py -l test_environment/test_urls.txt</code></li>
            <li>Verify detection in the results directory</li>
        </ol>
        
        <h2>Database Structure:</h2>
        <pre>
Table: users
- id (INT)
- username (VARCHAR)
- email (VARCHAR)
- password (VARCHAR)
        </pre>
    </div>
</body>
</html>
