#!/bin/bash
#
# Test Environment Setup Script
# Starts vulnerable applications for testing
#

set -e

echo "=================================="
echo "SQL Injection Test Environment"
echo "=================================="
echo ""

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo "❌ Docker is not installed. Please install Docker first."
    exit 1
fi

# Check if Docker Compose is installed
if ! docker compose version &> /dev/null; then
    echo "❌ Docker Compose is not installed. Please install Docker Compose first."
    exit 1
fi

echo "✅ Docker and Docker Compose found"
echo ""

# Navigate to test environment directory
cd "$(dirname "$0")"

echo "📦 Building and starting vulnerable applications..."
echo ""

# Build and start containers
docker compose up -d --build

echo ""
echo "⏳ Waiting for applications to start..."
sleep 5

echo ""
echo "=================================="
echo "✅ Test Environment Ready!"
echo "=================================="
echo ""
echo "Available applications:"
echo ""
echo "1. DVWA (Damn Vulnerable Web Application)"
echo "   URL: http://localhost:8080"
echo "   Default credentials: admin / password"
echo ""
echo "2. Custom Vulnerable App"
echo "   URL: http://localhost:8081"
echo "   Known vulnerable endpoints:"
echo "   - http://localhost:8081/user.php?id=1"
echo "   - http://localhost:8081/search.php?name=admin"
echo "   - http://localhost:8081/products.php?category=electronics&sort=price"
echo ""
echo "=================================="
echo "Testing commands:"
echo "=================================="
echo ""
echo "# Test single URL:"
echo "python3 ../sqli_recon.py -u 'http://localhost:8081/user.php?id=1'"
echo ""
echo "# Test all vulnerable endpoints:"
echo "python3 ../sqli_recon.py -l test_environment/test_urls.txt"
echo ""
echo "# Test with higher level and risk:"
echo "python3 ../sqli_recon.py -l test_environment/test_urls.txt --level 2 --risk 2"
echo ""
echo "=================================="
echo ""
echo "To stop the environment:"
echo "  docker compose down"
echo ""
