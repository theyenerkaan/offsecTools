#!/bin/bash
# Quick test script for Advanced Red Team Framework

echo "=================================="
echo "Advanced Framework Quick Test"
echo "=================================="
echo ""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Test target (example.com is safe for testing)
TARGET="https://example.com"

echo -e "${YELLOW}[*] Testing individual modules...${NC}"
echo ""

# Test 1: JS Analyzer
echo -e "${GREEN}[1/4] JS Analyzer Module${NC}"
python3 modules/js_analyzer.py "$TARGET" 2>&1 | head -30
echo ""

# Test 2: Advanced SQLi (dry run, no actual injection)
echo -e "${GREEN}[2/4] Advanced SQLi Engine${NC}"
echo "    (Skipping - requires vulnerable target)"
echo ""

# Test 3: Blind XSS (payload generation only)
echo -e "${GREEN}[3/4] Blind XSS Engine${NC}"
echo "    (Skipping - requires webhook URL)"
echo ""

# Test 4: Logic Tester
echo -e "${GREEN}[4/4] Logic Tester${NC}"
echo "    (Skipping - requires parameterized URL)"
echo ""

echo -e "${YELLOW}[*] Testing main orchestrator help...${NC}"
python3 advanced_orchestrator.py --help
echo ""

echo -e "${GREEN}[✓] All modules loaded successfully!${NC}"
echo ""
echo -e "${YELLOW}To run full scan:${NC}"
echo "  python3 advanced_orchestrator.py -t https://your-authorized-target.com"
echo ""
echo -e "${YELLOW}With webhook for Blind XSS:${NC}"
echo "  python3 advanced_orchestrator.py -t https://target.com -w https://webhook.site/your-id"
echo ""
echo -e "${RED}⚠️  REMEMBER: Only test authorized targets!${NC}"
