#!/bin/bash
#
# Quick Start Guide
# =================
# This script demonstrates the tool's capabilities step-by-step
#

set -e

echo "================================================================="
echo "SQL Injection Detection Tool - Quick Start"
echo "================================================================="
echo ""

# Step 1: Check dependencies
echo "Step 1: Checking dependencies..."
echo ""

if ! command -v python3 &> /dev/null; then
    echo "❌ Python3 is required but not installed"
    exit 1
fi
echo "✅ Python3: $(python3 --version)"

if ! command -v sqlmap &> /dev/null; then
    echo "❌ SQLMap is required but not installed"
    echo "Install with: sudo apt install sqlmap OR pip install sqlmap"
    exit 1
fi
echo "✅ SQLMap: $(sqlmap --version | head -1)"

echo ""

# Step 2: Start vulnerable test server
echo "Step 2: Starting vulnerable test server..."
echo ""

# Check if already running
if curl -s http://localhost:8081 > /dev/null 2>&1; then
    echo "✅ Test server already running on http://localhost:8081"
else
    echo "Starting server..."
    python3 test_environment/vulnerable_server.py > /dev/null 2>&1 &
    SERVER_PID=$!
    sleep 2
    
    if curl -s http://localhost:8081 > /dev/null 2>&1; then
        echo "✅ Server started (PID: $SERVER_PID)"
    else
        echo "❌ Failed to start server"
        exit 1
    fi
fi

echo ""

# Step 3: Verify server is vulnerable
echo "Step 3: Verifying vulnerable endpoint..."
echo ""

RESPONSE=$(curl -s "http://localhost:8081/user.php?id=1")
if echo "$RESPONSE" | grep -q "admin"; then
    echo "✅ Vulnerable endpoint is accessible"
    echo "   Response: $(echo $RESPONSE | jq -r '.query' 2>/dev/null || echo 'OK')"
else
    echo "❌ Endpoint not responding correctly"
    exit 1
fi

echo ""

# Step 4: Run the tool
echo "Step 4: Testing tool on a single vulnerable URL..."
echo "This may take 1-2 minutes as SQLMap performs thorough testing..."
echo ""

python3 sqli_recon.py -u "http://localhost:8081/user.php?id=1" -o quickstart_results -v

echo ""

# Step 5: Show results
echo "================================================================="
echo "Step 5: Results"
echo "================================================================="
echo ""

if [ -f "quickstart_results/vulnerable_urls.txt" ]; then
    echo "✅ SUCCESS! Vulnerability detected"
    echo ""
    echo "Vulnerable URL:"
    cat quickstart_results/vulnerable_urls.txt
    echo ""
    echo "Full report: quickstart_results/scan_report.txt"
    echo "JSON results: quickstart_results/scan_results.json"
else
    echo "❌ No vulnerabilities detected - this is unexpected!"
    echo "Check quickstart_results/ for details"
fi

echo ""
echo "================================================================="
echo "Next Steps:"
echo "================================================================="
echo ""
echo "1. Test other endpoints:"
echo "   python3 sqli_recon.py -l test_environment/test_urls.txt"
echo ""
echo "2. Increase detection level:"
echo "   python3 sqli_recon.py -u \"URL\" --level 2 --risk 2"
echo ""
echo "3. Use with real targets:"
echo "   python3 sqli_recon.py -d target-domain.com"
echo ""
echo "================================================================="
