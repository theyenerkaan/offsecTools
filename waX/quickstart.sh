#!/usr/bin/env bash
# Quick start script for waX scanner

set -e

echo "========================================"
echo "waX Scanner - Quick Start"
echo "========================================"
echo ""

# Check Python version
if ! command -v python3 &> /dev/null; then
    echo "Error: Python 3 is not installed"
    exit 1
fi

PYTHON_VERSION=$(python3 --version | cut -d' ' -f2)
echo "✓ Found Python $PYTHON_VERSION"

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo ""
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
echo "Activating virtual environment..."
source venv/bin/activate

# Install dependencies
echo ""
echo "Installing waX..."
pip install -q --upgrade pip
pip install -q -e .

echo ""
echo "✓ Installation complete!"
echo ""
echo "========================================"
echo "Quick Commands:"
echo "========================================"
echo ""
echo "1. Generate config:"
echo "   wax init-config config.yaml"
echo ""
echo "2. Run scan (localhost example):"
echo "   wax scan http://localhost:3000"
echo ""
echo "3. Test with OWASP Juice Shop:"
echo "   docker run -d -p 3000:3000 bkimminich/juice-shop"
echo "   wax scan http://localhost:3000"
echo ""
echo "4. View help:"
echo "   wax --help"
echo ""
echo "========================================"
echo "Remember: AUTHORIZED USE ONLY"
echo "========================================"
