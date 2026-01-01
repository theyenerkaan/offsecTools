#!/usr/bin/env python3
"""
Standalone Vulnerable Test Server
===================================

A simple HTTP server with intentionally vulnerable endpoints for testing.
No Docker required - runs directly with Python.
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import sqlite3
import json


class VulnerableHandler(BaseHTTPRequestHandler):
    """HTTP handler with intentionally vulnerable endpoints."""
    
    def do_GET(self):
        """Handle GET requests."""
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        
        # Route to appropriate handler
        if parsed.path == '/':
            self.serve_index()
        elif parsed.path == '/user.php':
            self.serve_user(params)
        elif parsed.path == '/search.php':
            self.serve_search(params)
        elif parsed.path == '/products.php':
            self.serve_products(params)
        elif parsed.path == '/autocomplete.php':
            self.serve_autocomplete(params)
        elif parsed.path == '/check.php':
            self.serve_check(params)
        else:
            self.send_error(404)
    
    def serve_index(self):
        """Serve index page."""
        html = """
<!DOCTYPE html>
<html>
<head>
    <title>Vulnerable Test Server</title>
    <style>
        body { font-family: Arial; margin: 40px; background: #f5f5f5; }
        .container { max-width: 800px; margin: 0 auto; background: white; padding: 20px; }
        h1 { color: #d32f2f; }
        .endpoint { background: #efefef; padding: 15px; margin: 10px 0; }
        code { background: #333; color: #0f0; padding: 2px 5px; }
    </style>
</head>
<body>
    <div class="container">
        <h1>⚠️ Vulnerable Test Server</h1>
        <p>This server contains intentional SQL injection vulnerabilities for testing.</p>
        
        <h2>Available Endpoints:</h2>
        
        <div class="endpoint">
            <h3>1. Numeric SQLi</h3>
            <p><code>GET /user.php?id=1</code></p>
            <a href="/user.php?id=1">Test it</a>
        </div>
        
        <div class="endpoint">
            <h3>2. String SQLi</h3>
            <p><code>GET /search.php?name=admin</code></p>
            <a href="/search.php?name=admin">Test it</a>
        </div>
        
        <div class="endpoint">
            <h3>3. Multiple Parameters</h3>
            <p><code>GET /products.php?category=electronics&sort=price</code></p>
            <a href="/products.php?category=electronics&sort=price">Test it</a>
        </div>
        
        <div class="endpoint">
            <h3>4. LIKE Injection</h3>
            <p><code>GET /autocomplete.php?query=test</code></p>
            <a href="/autocomplete.php?query=test">Test it</a>
        </div>
        
        <div class="endpoint">
            <h3>5. Time-Based Blind</h3>
            <p><code>GET /check.php?username=admin</code></p>
            <a href="/check.php?username=admin">Test it</a>
        </div>
    </div>
</body>
</html>
"""
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.end_headers()
        self.wfile.write(html.encode())
    
    def serve_user(self, params):
        """Vulnerable user lookup endpoint."""
        user_id = params.get('id', ['1'])[0]
        
        # Create in-memory database
        conn = sqlite3.connect(':memory:')
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        c.execute("CREATE TABLE users (id INTEGER, username TEXT, email TEXT)")
        c.execute("INSERT INTO users VALUES (1, 'admin', 'admin@test.com')")
        c.execute("INSERT INTO users VALUES (2, 'user', 'user@test.com')")
        c.execute("INSERT INTO users VALUES (3, 'test', 'test@test.com')")
        conn.commit()
        
        # VULNERABLE: Direct SQL injection
        query = f"SELECT * FROM users WHERE id = {user_id}"
        
        try:
            results = c.execute(query).fetchall()
            data = [dict(row) for row in results]
            
            response = {
                'success': True,
                'query': query,
                'data': data
            }
        except Exception as e:
            response = {
                'success': False,
                'error': str(e),
                'query': query
            }
        
        conn.close()
        self.send_json(response)
    
    def serve_search(self, params):
        """Vulnerable search endpoint."""
        name = params.get('name', ['admin'])[0]
        
        conn = sqlite3.connect(':memory:')
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        c.execute("CREATE TABLE users (id INTEGER, username TEXT, role TEXT)")
        c.execute("INSERT INTO users VALUES (1, 'admin', 'administrator')")
        c.execute("INSERT INTO users VALUES (2, 'john', 'user')")
        c.execute("INSERT INTO users VALUES (3, 'jane', 'moderator')")
        conn.commit()
        
        # VULNERABLE: String injection with quotes
        query = f"SELECT * FROM users WHERE username = '{name}'"
        
        try:
            results = c.execute(query).fetchall()
            data = [dict(row) for row in results]
            
            response = {
                'success': True,
                'query': query,
                'data': data
            }
        except Exception as e:
            response = {
                'success': False,
                'error': str(e),
                'query': query
            }
        
        conn.close()
        self.send_json(response)
    
    def serve_products(self, params):
        """Vulnerable products endpoint with multiple parameters."""
        category = params.get('category', ['electronics'])[0]
        sort = params.get('sort', ['price'])[0]
        
        conn = sqlite3.connect(':memory:')
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        c.execute("CREATE TABLE products (id INTEGER, name TEXT, category TEXT, price REAL)")
        c.execute("INSERT INTO products VALUES (1, 'Laptop', 'electronics', 999.99)")
        c.execute("INSERT INTO products VALUES (2, 'Phone', 'electronics', 699.99)")
        c.execute("INSERT INTO products VALUES (3, 'Desk', 'furniture', 299.99)")
        conn.commit()
        
        # VULNERABLE: Both parameters
        query = f"SELECT * FROM products WHERE category = '{category}' ORDER BY {sort}"
        
        try:
            results = c.execute(query).fetchall()
            data = [dict(row) for row in results]
            
            response = {
                'success': True,
                'query': query,
                'data': data
            }
        except Exception as e:
            response = {
                'success': False,
                'error': str(e),
                'query': query
            }
        
        conn.close()
        self.send_json(response)
    
    def serve_autocomplete(self, params):
        """Vulnerable autocomplete with LIKE injection."""
        query_param = params.get('query', ['test'])[0]
        
        conn = sqlite3.connect(':memory:')
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        c.execute("CREATE TABLE items (id INTEGER, title TEXT)")
        c.execute("INSERT INTO items VALUES (1, 'Test Item')")
        c.execute("INSERT INTO items VALUES (2, 'Testing Tools')")
        c.execute("INSERT INTO items VALUES (3, 'Production Data')")
        conn.commit()
        
        # VULNERABLE: LIKE injection
        query = f"SELECT * FROM items WHERE title LIKE '%{query_param}%'"
        
        try:
            results = c.execute(query).fetchall()
            data = [dict(row) for row in results]
            
            response = {
                'success': True,
                'query': query,
                'data': data
            }
        except Exception as e:
            response = {
                'success': False,
                'error': str(e),
                'query': query
            }
        
        conn.close()
        self.send_json(response)
    
    def serve_check(self, params):
        """Time-based blind SQLi endpoint."""
        username = params.get('username', ['admin'])[0]
        
        conn = sqlite3.connect(':memory:')
        c = conn.cursor()
        
        c.execute("CREATE TABLE accounts (id INTEGER, username TEXT, active INTEGER)")
        c.execute("INSERT INTO accounts VALUES (1, 'admin', 1)")
        c.execute("INSERT INTO accounts VALUES (2, 'user', 1)")
        conn.commit()
        
        # VULNERABLE: Time-based blind
        query = f"SELECT COUNT(*) FROM accounts WHERE username = '{username}' AND active = 1"
        
        try:
            import time
            start = time.time()
            c.execute(query)
            duration = time.time() - start
            
            response = {
                'success': True,
                'message': 'Check completed',
                'duration': f'{duration * 1000:.2f}ms'
            }
        except Exception as e:
            response = {
                'success': False,
                'error': 'Check failed'
            }
        
        conn.close()
        self.send_json(response)
    
    def send_json(self, data):
        """Send JSON response."""
        self.send_response(200)
        self.send_header('Content-type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(data, indent=2).encode())
    
    def log_message(self, format, *args):
        """Custom log format."""
        print(f"[{self.address_string()}] {format % args}")


def main():
    """Start the vulnerable test server."""
    port = 8081
    server = HTTPServer(('0.0.0.0', port), VulnerableHandler)
    
    print("=" * 70)
    print("Vulnerable Test Server")
    print("=" * 70)
    print(f"Server running on http://localhost:{port}")
    print("")
    print("Vulnerable endpoints:")
    print(f"  - http://localhost:{port}/user.php?id=1")
    print(f"  - http://localhost:{port}/search.php?name=admin")
    print(f"  - http://localhost:{port}/products.php?category=electronics&sort=price")
    print(f"  - http://localhost:{port}/autocomplete.php?query=test")
    print(f"  - http://localhost:{port}/check.php?username=admin")
    print("")
    print("Press Ctrl+C to stop")
    print("=" * 70)
    print("")
    
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n\nServer stopped")


if __name__ == '__main__':
    main()
