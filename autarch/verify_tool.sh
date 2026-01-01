#!/bin/bash
#
# Quick verification script
# Tests if the tool can detect known vulnerabilities
#

set -e

echo "=================================="
echo "SQLi Detection Tool Verification"
echo "=================================="
echo ""

# Check if test environment is running
if ! curl -s http://localhost:8081 > /dev/null 2>&1; then
    echo "❌ Test environment is not running!"
    echo "Start it with: cd test_environment && ./start_test_env.sh"
    exit 1
fi

echo "✅ Test environment is running"
echo ""

# Check if sqlmap is installed
if ! command -v sqlmap &> /dev/null; then
    echo "⚠️  SQLMap is not installed. The tool requires SQLMap."
    echo "Install: sudo apt install sqlmap    # Debian/Ubuntu"
    echo "     or: brew install sqlmap        # macOS"
    echo "     or: pip install sqlmap"
    exit 1
fi

echo "✅ SQLMap found: $(sqlmap --version | head -1)"
echo ""

# Verify PHP endpoints are accessible
echo "🔍 Verifying vulnerable endpoints..."
echo ""

endpoints=(
    "http://localhost:8081/user.php?id=1"
    "http://localhost:8081/search.php?name=admin"
    "http://localhost:8081/products.php?category=electronics&sort=price"
)

for url in "${endpoints[@]}"; do
    if curl -s "$url" | grep -q "success"; then
        echo "✅ $(echo $url | cut -d'?' -f1 | rev | cut -d'/' -f1 | rev)"
    else
        echo "❌ Failed to access: $url"
    fi
done

echo ""
echo "=================================="
echo "Running tool verification..."
echo "=================================="
echo ""

# Run the tool on a single known vulnerable endpoint
python3 sqli_recon.py -u "http://localhost:8081/user.php?id=1" -o test_results --verbose

echo ""
echo "=================================="
echo "Verification Results"
echo "=================================="
echo ""

# Check if vulnerability was detected
if [ -f "test_results/vulnerable_urls.txt" ]; then
    echo "✅ PASS: Tool detected vulnerabilities"
    echo ""
    echo "Vulnerable URLs found:"
    cat test_results/vulnerable_urls.txt
    echo ""
    echo "Full report: test_results/scan_report.txt"
else
    echo "❌ FAIL: No vulnerabilities detected"
    echo ""
    echo "This indicates a problem. Check test_results/scan_report.txt for details."
fi

echo ""
echo "=================================="
