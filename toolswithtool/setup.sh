#!/bin/bash

# Red Team Framework - Quick Start Script

echo "╔═══════════════════════════════════════════════════════════════════╗"
echo "║                                                                   ║"
echo "║           Red Team Automation Framework - Setup               ║"
echo "║                                                                   ║"
echo "╚═══════════════════════════════════════════════════════════════════╝"
echo ""

# Renk kodları
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Python kontrolü
echo -e "${YELLOW}[*] Python sürümü kontrol ediliyor...${NC}"
if command -v python3 &> /dev/null; then
    PYTHON_VERSION=$(python3 --version)
    echo -e "${GREEN}[✓] $PYTHON_VERSION bulundu${NC}"
else
    echo -e "${RED}[✗] Python3 bulunamadı!${NC}"
    exit 1
fi

# Virtual environment oluştur
echo -e "\n${YELLOW}[*] Virtual environment oluşturuluyor...${NC}"
if [ ! -d "venv" ]; then
    python3 -m venv venv
    echo -e "${GREEN}[✓] Virtual environment oluşturuldu${NC}"
else
    echo -e "${GREEN}[✓] Virtual environment zaten mevcut${NC}"
fi

# Virtual environment aktive et
echo -e "\n${YELLOW}[*] Virtual environment aktive ediliyor...${NC}"
source venv/bin/activate

# Bağımlılıkları yükle
echo -e "\n${YELLOW}[*] Python bağımlılıkları yükleniyor...${NC}"
pip install -q --upgrade pip
pip install -q -r requirements.txt
echo -e "${GREEN}[✓] Bağımlılıklar yüklendi${NC}"

# Harici araçları kontrol et
echo -e "\n${YELLOW}[*] Harici araçlar kontrol ediliyor...${NC}"

check_tool() {
    if command -v $1 &> /dev/null; then
        echo -e "${GREEN}[✓] $1 bulundu${NC}"
        return 0
    else
        echo -e "${RED}[✗] $1 bulunamadı (opsiyonel)${NC}"
        return 1
    fi
}

check_tool "nmap"
check_tool "sqlmap"
check_tool "msfconsole"
check_tool "john"
check_tool "hashcat"

# Dizinleri oluştur
echo -e "\n${YELLOW}[*] Gerekli dizinler oluşturuluyor...${NC}"
mkdir -p logs results payloads exfiltrated_data
echo -e "${GREEN}[✓] Dizinler hazır${NC}"

# Main.py'yi çalıştırılabilir yap
echo -e "\n${YELLOW}[*] İzinler ayarlanıyor...${NC}"
chmod +x main.py
chmod +x c2_server.py
echo -e "${GREEN}[✓] İzinler ayarlandı${NC}"

echo -e "\n╔═══════════════════════════════════════════════════════════════════╗"
echo -e "║                     ${GREEN}KURULUM TAMAMLANDI${NC}                           ║"
echo -e "╚═══════════════════════════════════════════════════════════════════╝"

echo -e "\n${YELLOW}Kullanım:${NC}"
echo -e "  1. C2 Server'ı başlat (başka bir terminal'de):"
echo -e "     ${GREEN}python3 c2_server.py${NC}"
echo -e ""
echo -e "  2. Framework'ü çalıştır:"
echo -e "     ${GREEN}python3 main.py -t http://testphp.vulnweb.com${NC}"
echo -e ""
echo -e "${RED}⚠️  UYARI: SADECE yetkili test ortamlarında kullanın!${NC}"
echo ""
