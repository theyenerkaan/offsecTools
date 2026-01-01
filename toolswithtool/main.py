#!/usr/bin/env python3
"""
Red Team Automation Framework - Core Hub

⚠️  YASAL UYARI ⚠️
Bu araç SADECE yetkili penetrasyon testleri ve güvenlik araştırmaları için tasarlanmıştır.
Yetkisiz sistemlere karşı kullanımı KESİNLİKLE YASAKTIR ve ciddi hukuki sonuçlara yol açar.

Kullanıcı, bu aracı kullanarak ilgili yasalara ve etik kurallara uygun davranacağını kabul eder.
"""

import sys
import asyncio
import argparse
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional

# Modüller
from config import *
from modules.tool_orchestrator import ToolOrchestrator
from modules.xss_engine import XSSEngine
from modules.exploit_handler import ExploitHandler
from modules.post_exploitation import PostExploitation
from modules.stealth import StealthManager
from handlers.sqli_handler import SQLiHandler
from handlers.xss_handler import XSSHandler


class RedTeamFramework:
    """Ana Red Team Automation Framework Sınıfı"""
    
    def __init__(self, target: str):
        """
        Framework'ü başlat
        
        Args:
            target: Hedef URL veya IP adresi
        """
        self.target = target
        self.session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.results = {
            "target": target,
            "session_id": self.session_id,
            "start_time": datetime.now().isoformat(),
            "vulnerabilities": [],
            "exploits": [],
            "exfiltrated_data": [],
        }
        
        # Logger'ı ayarla
        self._setup_logging()
        
        # Güvenlik kontrolü
        self._safety_check()
        
        # Modülleri başlat
        self.logger.info(f"🚀 Red Team Framework başlatılıyor - Hedef: {target}")
        self.stealth = StealthManager()
        self.orchestrator = ToolOrchestrator()
        self.xss_engine = XSSEngine()
        self.exploit_handler = ExploitHandler(self)
        self.post_exploit = PostExploitation()
        
        # Handler'ları kaydet
        self.handlers = {
            "sqli": SQLiHandler(self),
            "xss": XSSHandler(self),
        }
        
    def _setup_logging(self):
        """Logging sistemini yapılandır"""
        log_file = LOGS_DIR / f"session_{self.session_id}.log"
        
        logging.basicConfig(
            level=getattr(logging, LOG_LEVEL),
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler(sys.stdout),
            ],
        )
        self.logger = logging.getLogger("RedTeamFramework")
        
    def _safety_check(self):
        """Güvenlik kontrolleri yap"""
        if not SAFETY_CONFIG["require_target_confirmation"]:
            return
            
        # Kara listeyi kontrol et
        for blocked in SAFETY_CONFIG["blacklisted_ips"]:
            if blocked in self.target:
                self.logger.error(f"❌ HATA: {self.target} kara listede!")
                sys.exit(1)
        
        # Kullanıcı onayı al
        print("\n" + "="*70)
        print("⚠️  YASAL UYARI VE SORUMLULUK")
        print("="*70)
        print(f"Hedef: {self.target}")
        print("\nBu aracı kullanarak şunları kabul ediyorsunuz:")
        print("1. Hedef sistem üzerinde test yapma YETKİNİZ var")
        print("2. Tüm yasal ve etik kurallara uyacaksınız")
        print("3. Sorumluluğun tamamen size ait olduğunu anlıyorsunuz")
        print("="*70)
        
        # /dev/tty'den oku böylece pipeline kullanılsa bile kullanıcı interaktif olarak yazabilir
        try:
            with open('/dev/tty', 'r') as tty_in:
                print("\nDevam etmek istiyor musunuz? (EVET yazın): ", end='', flush=True)
                response = tty_in.readline().strip()
        except Exception as e:
            # /dev/tty yoksa (non-interactive) fallback olarak stdin kullan
            self.logger.warning(f"Terminal erişimi yok, stdin kullanılıyor: {e}")
            response = input("\nDevam etmek istiyor musunuz? (EVET yazın): ").strip()
        
        if response != "EVET":
            self.logger.info("İşlem kullanıcı tarafından iptal edildi")
            sys.exit(0)
    
    async def scan_and_exploit(self):
        """Ana tarama ve exploit akışı"""
        self.logger.info("🔍 Tarama başlatılıyor...")
        
        try:
            # 1. İlk keşif (Nmap)
            await self._initial_reconnaissance()
            
            # 2. Web zafiyet taraması
            await self._web_vulnerability_scan()
            
            # 3. Bulunan zafiyetleri exploit et
            await self._exploit_vulnerabilities()
            
            # 4. Post-exploitation
            await self._post_exploitation_phase()
            
            # 5. Rapor oluştur
            self._generate_report()
            
        except KeyboardInterrupt:
            self.logger.warning("\n⚠️  İşlem kullanıcı tarafından durduruldu")
        except Exception as e:
            self.logger.error(f"❌ Kritik hata: {e}", exc_info=True)
        finally:
            self.logger.info("✅ Oturum tamamlandı")
    
    async def _initial_reconnaissance(self):
        """İlk keşif aşaması"""
        self.logger.info("🌐 Nmap ile port taraması yapılıyor...")
        
        # Stealth modu aktifse gecikme ekle
        if STEALTH_MODE:
            await self.stealth.apply_jitter()
        
        # Nmap taraması
        nmap_results = await self.orchestrator.run_nmap(
            self.target,
            scan_type="default"
        )
        
        self.results["nmap_scan"] = nmap_results
        self.logger.info(f"✅ Port taraması tamamlandı - {len(nmap_results.get('open_ports', []))} açık port")
    
    async def _web_vulnerability_scan(self):
        """Web zafiyet taraması"""
        self.logger.info("🕷️  Web zafiyet taraması başlatılıyor...")
        
        # Basit bir XSS/SQLi tespiti (gerçek projede daha kapsamlı)
        vulnerabilities = await self._detect_vulnerabilities()
        
        self.results["vulnerabilities"] = vulnerabilities
        self.logger.info(f"✅ {len(vulnerabilities)} zafiyet tespit edildi")
        
        for vuln in vulnerabilities:
            self.logger.warning(f"🔴 [{vuln['type']}] {vuln['url']} - {vuln['parameter']}")
    
    async def _detect_vulnerabilities(self) -> List[Dict]:
        """Zafiyet tespiti (demo amaçlı basitleştirilmiş)"""
        # Gerçek uygulamada buraya kapsamlı scanner entegre edilir
        vulnerabilities = []
        
        # XSS tespiti örneği
        xss_results = await self.xss_engine.scan_for_xss(self.target)
        vulnerabilities.extend(xss_results)
        
        # SQLi tespiti örneği (sqlmap üzerinden)
        sqli_results = await self.orchestrator.run_sqlmap(
            self.target,
            scan_only=True
        )
        if sqli_results.get("vulnerable"):
            vulnerabilities.append({
                "type": "SQLi",
                "url": self.target,
                "parameter": sqli_results.get("parameter"),
                "severity": "CRITICAL",
            })
        
        return vulnerabilities
    
    async def _exploit_vulnerabilities(self):
        """Tespit edilen zafiyetleri exploit et"""
        self.logger.info("💥 Exploit aşaması başlatılıyor...")
        
        for vuln in self.results["vulnerabilities"]:
            vuln_type = vuln["type"].lower()
            
            if vuln_type in self.handlers:
                self.logger.info(f"🎯 {vuln_type.upper()} exploit ediliyor...")
                
                # İlgili handler'ı çağır
                handler = self.handlers[vuln_type]
                exploit_result = await handler.handle(vuln)
                
                self.results["exploits"].append(exploit_result)
                
                # Stealth modu
                if STEALTH_MODE:
                    await self.stealth.apply_jitter()
    
    async def _post_exploitation_phase(self):
        """Post-exploitation işlemleri"""
        if not self.results["exploits"]:
            self.logger.info("ℹ️  Başarılı exploit yok, post-exploitation atlanıyor")
            return
        
        self.logger.info("🔓 Post-exploitation aşaması başlatılıyor...")
        
        # Başarılı exploitler için post-exploitation
        for exploit in self.results["exploits"]:
            if exploit.get("success"):
                post_results = await self.post_exploit.run(exploit)
                exploit["post_exploitation"] = post_results
    
    def _generate_report(self):
        """Sonuç raporu oluştur"""
        self.results["end_time"] = datetime.now().isoformat()
        
        report_file = RESULTS_DIR / f"report_{self.session_id}.json"
        
        import json
        with open(report_file, "w") as f:
            json.dump(self.results, f, indent=2)
        
        self.logger.info(f"📊 Rapor oluşturuldu: {report_file}")
        
        # Özet istatistikler
        print("\n" + "="*70)
        print("📊 SONUÇ ÖZETİ")
        print("="*70)
        print(f"Hedef: {self.target}")
        print(f"Bulunan Zafiyet: {len(self.results['vulnerabilities'])}")
        print(f"Başarılı Exploit: {sum(1 for e in self.results['exploits'] if e.get('success'))}")
        print(f"Sızdırılan Veri: {len(self.results['exfiltrated_data'])} kayıt")
        print("="*70 + "\n")


async def main():
    """Ana fonksiyon"""
    parser = argparse.ArgumentParser(
        description="Red Team Automation Framework - Offensive Security Tool",
        epilog="⚠️  SADECE yetkili test ortamlarında kullanın!",
    )
    
    parser.add_argument(
        "-t", "--target",
        required=True,
        help="Hedef URL veya IP adresi (örn: http://testphp.vulnweb.com)",
    )
    
    parser.add_argument(
        "-m", "--mode",
        choices=["scan", "exploit", "full"],
        default="full",
        help="İşlem modu (varsayılan: full)",
    )
    
    parser.add_argument(
        "--no-stealth",
        action="store_true",
        help="Stealth modunu devre dışı bırak",
    )
    
    args = parser.parse_args()
    
    # Global config'i güncelle
    if args.no_stealth:
        global STEALTH_MODE
        STEALTH_MODE = False
    
    # Framework'ü başlat
    framework = RedTeamFramework(args.target)
    
    # Ana işlemi çalıştır
    await framework.scan_and_exploit()


if __name__ == "__main__":
    # ASCII Banner
    print("""
    ╔═══════════════════════════════════════════════════════════════════╗
    ║                                                                   ║
    ║      ██████╗ ███████╗██████╗     ████████╗███████╗ █████╗ ███╗   ╗║
    ║      ██╔══██╗██╔════╝██╔══██╗    ╚══██╔══╝██╔════╝██╔══██╗████╗  ║║
    ║      ██████╔╝█████╗  ██║  ██║       ██║   █████╗  ███████║██╔██╗ ║║
    ║      ██╔══██╗██╔══╝  ██║  ██║       ██║   ██╔══╝  ██╔══██║██║╚██╗║║
    ║      ██║  ██║███████╗██████╔╝       ██║   ███████╗██║  ██║██║ ╚████║
    ║      ╚═╝  ╚═╝╚══════╝╚═════╝        ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝
    ║                                                                   ║
    ║           Red Team Automation Framework v1.0                     ║
    ║           Advanced Offensive Security Tool                        ║
    ║                                                                   ║
    ╚═══════════════════════════════════════════════════════════════════╝
    
    ⚠️  YASAL UYARI: SADECE yetkili test ortamlarında kullanın!
    
    """)
    
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n\n[!] Program sonlandırıldı.")
        sys.exit(0)
