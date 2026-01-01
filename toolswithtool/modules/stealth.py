"""
Stealth Manager - Anti-Detection & Evasion Module

Bu modül, tespit edilmemek için jitter, obfuscation ve anti-detection
teknikleri uygular.
"""

import asyncio
import random
import logging
from typing import Optional
from config import (
    STEALTH_MODE,
    JITTER_MIN,
    JITTER_MAX,
    RANDOMIZE_USER_AGENTS,
    USER_AGENTS
)


class StealthManager:
    """Stealth ve evasion teknikleri yöneticisi"""
    
    def __init__(self):
        self.logger = logging.getLogger(self.__class__.__name__)
        self.request_count = 0
        self.last_request_time = 0
        
    async def apply_jitter(self, custom_delay: Optional[float] = None):
        """
        İstekler arasına rastgele gecikme ekle
        
        Args:
            custom_delay: Özel gecikme süresi (saniye)
        """
        if not STEALTH_MODE:
            return
        
        delay = custom_delay or random.uniform(JITTER_MIN, JITTER_MAX)
        
        self.logger.debug(f"⏱️  Jitter uygulanıyor: {delay:.2f} saniye")
        await asyncio.sleep(delay)
        
        self.request_count += 1
    
    def get_random_user_agent(self) -> str:
        """Rastgele User-Agent döndür"""
        if not RANDOMIZE_USER_AGENTS:
            return USER_AGENTS[0]
        
        return random.choice(USER_AGENTS)
    
    def get_request_headers(self) -> dict:
        """Anti-detection için HTTP header'ları oluştur"""
        return {
            "User-Agent": self.get_random_user_agent(),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
            "DNT": "1",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
        }
    
    def obfuscate_string(self, text: str) -> str:
        """String'i obfuscate et"""
        # Basit XOR obfuscation
        key = random.randint(1, 255)
        obfuscated = ''.join([chr(ord(c) ^ key) for c in text])
        
        return obfuscated, key
