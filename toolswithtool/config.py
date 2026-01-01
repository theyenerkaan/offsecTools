"""
Red Team Automation Framework - Configuration Module

⚠️  UYARI: Bu araç SADECE yetkili sızma testlerinde kullanılmalıdır!
Yetkisiz sistemlere saldırı yapmak yasadışıdır ve ciddi cezai yaptırımlara tabidir.
"""

import os
from pathlib import Path

# ============================================================================
# GENEL AYARLAR
# ============================================================================
DEBUG_MODE = True
VERBOSE = True
LOG_LEVEL = "INFO"  # DEBUG, INFO, WARNING, ERROR, CRITICAL

# ============================================================================
# DIZIN YAPILANDIRMASI
# ============================================================================
BASE_DIR = Path(__file__).resolve().parent
LOGS_DIR = BASE_DIR / "logs"
RESULTS_DIR = BASE_DIR / "results"
PAYLOADS_DIR = BASE_DIR / "payloads"

# Dizinleri oluştur
for directory in [LOGS_DIR, RESULTS_DIR, PAYLOADS_DIR]:
    directory.mkdir(exist_ok=True)

# ============================================================================
# C2 (COMMAND & CONTROL) AYARLARI
# ============================================================================
C2_ENABLED = True
C2_WEBHOOK_URL = "http://localhost:8080/exfil"  # Exfiltration endpoint
C2_SERVER_HOST = "0.0.0.0"
C2_SERVER_PORT = 8080
C2_SECRET_KEY = "change_me_in_production_!!!"

# ============================================================================
# STEALTH & EVASION AYARLARI
# ============================================================================
STEALTH_MODE = True
JITTER_MIN = 1.0  # Minimum gecikme (saniye)
JITTER_MAX = 5.0  # Maximum gecikme (saniye)
OBFUSCATE_PAYLOADS = True
RANDOMIZE_USER_AGENTS = True

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
]

# ============================================================================
# ARAÇ YAPILANDIRMASI
# ============================================================================

# SQLMap Ayarları
SQLMAP_CONFIG = {
    "api_url": "http://127.0.0.1:8775",
    "executable": "sqlmap",  # veya tam path: /usr/bin/sqlmap
    "default_options": {
        "batch": True,
        "level": 3,
        "risk": 2,
        "threads": 5,
        "timeout": 30,
    },
    "auto_dump": True,
    "auto_os_shell": True,  # RCE denemesi yap
}

# Nmap Ayarları
NMAP_CONFIG = {
    "executable": "nmap",
    "default_scan": "-sV -sC -O --script vuln",
    "aggressive_scan": "-A -T4 -p-",
    "stealth_scan": "-sS -T2",
}

# Metasploit Ayarları
METASPLOIT_CONFIG = {
    "msfrpc_host": "127.0.0.1",
    "msfrpc_port": 55553,
    "msfrpc_user": "msf",
    "msfrpc_pass": "password123",
    "msfvenom_path": "msfvenom",
}

# ============================================================================
# EXPLOIT HANDLER AYARLARI
# ============================================================================

# SQLi Handler
SQLI_HANDLER_CONFIG = {
    "auto_escalate": True,
    "dump_databases": True,
    "search_credentials": True,
    "attempt_file_read": True,
    "target_files": [
        "/etc/passwd",
        "/etc/shadow",
        "C:\\Windows\\System32\\config\\SAM",
    ],
}

# XSS Handler
XSS_HANDLER_CONFIG = {
    "auto_exfiltrate": True,
    "target_data": [
        "cookies",
        "localStorage",
        "sessionStorage",
        "document.body.innerHTML",
    ],
    "session_hijack": True,
    "keylogger": False,  # Etik sebeplerle varsayılan olarak kapalı
}

# ============================================================================
# POST-EXPLOITATION AYARLARI
# ============================================================================
POST_EXPLOIT_CONFIG = {
    "enable_privesc_scan": True,
    "enable_hash_cracking": True,
    "enable_persistence": False,  # Tehlikeli - dikkatli kullan!
    
    # Hash Cracking
    "hashcat_executable": "hashcat",
    "wordlist": "/usr/share/wordlists/rockyou.txt",
    "john_executable": "john",
    
    # Privilege Escalation Checks
    "privesc_scripts": [
        "linpeas.sh",
        "winpeas.exe",
    ],
    
    # Config Files to Search
    "config_files": [
        "web.config",
        "config.php",
        ".env",
        "settings.py",
        "application.properties",
    ],
}

# ============================================================================
# SMART CHAINING RULES
# ============================================================================
CHAINING_RULES = {
    "xss_to_admin_session": {
        "enabled": True,
        "actions": [
            "steal_admin_cookie",
            "search_file_upload",
            "search_rce_endpoints",
            "attempt_shell_upload",
        ],
    },
    "sqli_to_shell": {
        "enabled": True,
        "actions": [
            "dump_credentials",
            "attempt_os_shell",
            "write_webshell",
            "privilege_escalation",
        ],
    },
    "rce_to_persistence": {
        "enabled": False,  # Tehlikeli!
        "actions": [
            "create_backdoor_user",
            "install_reverse_shell",
            "modify_startup_scripts",
        ],
    },
}

# ============================================================================
# SCANNING & DETECTION
# ============================================================================
SCAN_CONFIG = {
    "max_threads": 10,
    "timeout": 30,
    "retry_count": 3,
    "follow_redirects": True,
    "verify_ssl": False,
}

# ============================================================================
# REPORTING
# ============================================================================
REPORT_CONFIG = {
    "auto_generate": True,
    "format": "json",  # json, html, pdf
    "include_screenshots": False,
    "include_raw_data": True,
}

# ============================================================================
# SAFETY LIMITS (Kazaları Önlemek İçin)
# ============================================================================
SAFETY_CONFIG = {
    "require_target_confirmation": True,
    "max_requests_per_minute": 60,
    "blacklisted_ips": [
        "127.0.0.1",
        "localhost",
        # Gateway'inizi buraya ekleyin
    ],
    "allowed_target_ranges": [
        # Kendi sunucularınız - test için onaylandı
        "yilgarhomelab.online",
        "palis.app",
    ],
}
