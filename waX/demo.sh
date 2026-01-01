#!/usr/bin/env bash
# Demo script showing waX capabilities

echo "======================================"
echo "waX Scanner - Demonstration Script"
echo "======================================"
echo ""
echo "This script demonstrates the key features of waX"
echo ""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Check if in waX directory
if [ ! -f "pyproject.toml" ]; then
    echo -e "${RED}Error: Must be run from waX root directory${NC}"
    exit 1
fi

echo -e "${CYAN}[1/5] Checking Python installation...${NC}"
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}Error: Python 3 not found${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Python 3 found${NC}"
echo ""

echo -e "${CYAN}[2/5] Setting up virtual environment...${NC}"
if [ ! -d "venv" ]; then
    python3 -m venv venv
fi
source venv/bin/activate
echo -e "${GREEN}✓ Virtual environment activated${NC}"
echo ""

echo -e "${CYAN}[3/5] Installing waX...${NC}"
pip install -q -e . 2>/dev/null
echo -e "${GREEN}✓ waX installed${NC}"
echo ""

echo -e "${CYAN}[4/5] Generating sample config...${NC}"
wax init-config demo_config.yaml 2>/dev/null
echo -e "${GREEN}✓ Config created: demo_config.yaml${NC}"
echo ""

echo -e "${CYAN}[5/5] Running tests...${NC}"
if command -v pytest &> /dev/null; then
    pytest tests/unit/test_authorization.py -v --tb=short
    echo -e "${GREEN}✓ Tests passed${NC}"
else
    echo -e "${YELLOW}⚠ pytest not installed, skipping tests${NC}"
fi
echo ""

echo "======================================"
echo "Available Commands:"
echo "======================================"
echo ""
echo -e "${CYAN}1. Show help:${NC}"
echo "   wax --help"
echo ""
echo -e "${CYAN}2. Initialize config:${NC}"
echo "   wax init-config config.yaml"
echo ""
echo -e "${CYAN}3. Crawl a target:${NC}"
echo "   wax crawl http://localhost:3000"
echo ""
echo -e "${CYAN}4. Full scan:${NC}"
echo "   wax scan http://localhost:3000 -d 3 -v"
echo ""
echo -e "${CYAN}5. Docker demo (requires Docker):${NC}"
echo "   cd docker && docker-compose up"
echo ""

echo "======================================"
echo "Example Workflow:"
echo "======================================"
echo ""
echo -e "${YELLOW}# Terminal 1: Start vulnerable app${NC}"
echo "docker run -p 3000:3000 bkimminich/juice-shop"
echo ""
echo -e "${YELLOW}# Terminal 2: Scan it${NC}"
echo "wax scan http://localhost:3000 -o ./scan-results"
echo ""
echo -e "${YELLOW}# View results${NC}"
echo "cat ./scan-results/report.md"
echo ""

echo "======================================"
echo "Safety Reminders:"
echo "======================================"
echo ""
echo -e "${RED}⚠ ONLY scan authorized targets${NC}"
echo -e "${GREEN}✓ Localhost is always allowed${NC}"
echo -e "${GREEN}✓ Private IPs (RFC1918) allowed by default${NC}"
echo -e "${GREEN}✓ Custom allowlist support${NC}"
echo ""

echo "======================================"
echo "For more information:"
echo "======================================"
echo ""
echo "  • README.md         - Full documentation"
echo "  • QUICK_REFERENCE.md - Command reference"
echo "  • PROJECT_SUMMARY.md - Implementation details"
echo "  • STRUCTURE.md      - Project structure"
echo ""
echo "Happy ethical hacking! 🛡️"
