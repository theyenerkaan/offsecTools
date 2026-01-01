"""
URL Collection Module
====================

Collects URLs from multiple sources: Wayback Machine, gau, hakrawler.

Design Decision: Modular architecture allows easy addition of new sources.
Each source is independent and failures are graceful.
"""

import logging
import subprocess
from typing import List, Set
from pathlib import Path

from core.config import Config


class URLCollector:
    """Collects URLs from various historical and live sources."""
    
    def __init__(self, config: Config):
        """
        Initialize URL collector.
        
        Args:
            config: Tool configuration
        """
        self.config = config
        self.logger = logging.getLogger("sqli_recon.collector")
    
    def collect(self) -> List[str]:
        """
        Collect URLs from all enabled sources with autonomous discovery.
        
        Returns:
            List of unique URLs
            
        Design Decision: Use set to automatically deduplicate across sources.
        AUTONOMOUS ENHANCEMENT: If no historical URLs found, discover endpoints
        by crawling common paths and API routes.
        """
        urls: Set[str] = set()
        
        # Single URL mode
        if self.config.url:
            self.logger.info(f"Testing single URL: {self.config.url}")
            return [self.config.url]
        
        # URL list file mode
        if self.config.url_list_file:
            self.logger.info(f"Loading URLs from {self.config.url_list_file}")
            try:
                with open(self.config.url_list_file, 'r') as f:
                    file_urls = [line.strip() for line in f if line.strip()]
                    urls.update(file_urls)
                    self.logger.info(f"[+] Loaded {len(file_urls)} URLs from file")
            except FileNotFoundError:
                self.logger.error(f"[-] File not found: {self.config.url_list_file}")
            except Exception as e:
                self.logger.error(f"[-] Error reading file: {e}")
        
        # Domain mode - collect from various sources
        if self.config.domain:
            if not self.config.skip_wayback:
                wayback_urls = self._collect_wayback()
                urls.update(wayback_urls)
            
            if self.config.use_gau:
                gau_urls = self._collect_gau()
                urls.update(gau_urls)
            
            if self.config.use_hakrawler:
                hakrawler_urls = self._collect_hakrawler()
                urls.update(hakrawler_urls)
            
            # AUTONOMOUS ENHANCEMENT: If no URLs found, discover common endpoints
            if not urls:
                self.logger.info("[*] No historical URLs found - attempting autonomous discovery")
                discovered_urls = self._autonomous_discovery()
                urls.update(discovered_urls)
        
        return sorted(list(urls))
    
    def _collect_wayback(self) -> List[str]:
        """
        Collect URLs from Wayback Machine.
        
        Why WaybackURLs: Often reveals old, forgotten endpoints that may
        still be live and vulnerable. Historical data is invaluable for
        finding legacy code paths.
        
        Returns:
            List of URLs from Wayback Machine
        """
        self.logger.info("[*] Collecting URLs from Wayback Machine...")
        
        try:
            # Check if waybackurls is installed
            check = subprocess.run(
                ["which", "waybackurls"],
                capture_output=True,
                text=True
            )
            
            if check.returncode != 0:
                self.logger.error("[-] waybackurls not found. Install: go install github.com/tomnomnom/waybackurls@latest")
                return []
            
            # Run waybackurls
            result = subprocess.run(
                ["waybackurls", self.config.domain],
                capture_output=True,
                text=True,
                timeout=300  # 5 minute timeout
            )
            
            if result.returncode != 0:
                self.logger.error(f"[-] waybackurls failed: {result.stderr}")
                return []
            
            urls = [line.strip() for line in result.stdout.splitlines() if line.strip()]
            self.logger.info(f"[+] Wayback Machine: {len(urls)} URLs")
            return urls
            
        except subprocess.TimeoutExpired:
            self.logger.error("[-] waybackurls timed out")
            return []
        except Exception as e:
            self.logger.error(f"[-] Error collecting from Wayback: {e}")
            return []
    
    def _collect_gau(self) -> List[str]:
        """
        Collect URLs using gau (GetAllUrls).
        
        Why gau: Aggregates URLs from multiple sources (Wayback, Common Crawl,
        Alien Vault OTX). Provides broader coverage than Wayback alone.
        
        Returns:
            List of URLs from gau
        """
        self.logger.info("[*] Collecting URLs using gau...")
        
        try:
            check = subprocess.run(
                ["which", "gau"],
                capture_output=True,
                text=True
            )
            
            if check.returncode != 0:
                self.logger.error("[-] gau not found. Install: go install github.com/lc/gau/v2/cmd/gau@latest")
                return []
            
            result = subprocess.run(
                ["gau", "--subs", self.config.domain],
                capture_output=True,
                text=True,
                timeout=300
            )
            
            if result.returncode != 0:
                self.logger.error(f"[-] gau failed: {result.stderr}")
                return []
            
            urls = [line.strip() for line in result.stdout.splitlines() if line.strip()]
            self.logger.info(f"[+] gau: {len(urls)} URLs")
            return urls
            
        except subprocess.TimeoutExpired:
            self.logger.error("[-] gau timed out")
            return []
        except Exception as e:
            self.logger.error(f"[-] Error collecting with gau: {e}")
            return []
    
    def _collect_hakrawler(self) -> List[str]:
        """
        Collect URLs using hakrawler.
        
        Why hakrawler: Fast web crawler that discovers URLs by actively
        crawling the target. Finds live endpoints that may not be in
        historical archives.
        
        Returns:
            List of URLs from hakrawler
        """
        self.logger.info("[*] Collecting URLs using hakrawler...")
        
        try:
            check = subprocess.run(
                ["which", "hakrawler"],
                capture_output=True,
                text=True
            )
            
            if check.returncode != 0:
                self.logger.error("[-] hakrawler not found. Install: go install github.com/hakluke/hakrawler@latest")
                return []
            
            # hakrawler takes URL as input
            result = subprocess.run(
                ["hakrawler", "-url", f"https://{self.config.domain}", "-depth", "2"],
                capture_output=True,
                text=True,
                timeout=300
            )
            
            if result.returncode != 0:
                self.logger.error(f"[-] hakrawler failed: {result.stderr}")
                return []
            
            urls = [line.strip() for line in result.stdout.splitlines() if line.strip()]
            self.logger.info(f"[+] hakrawler: {len(urls)} URLs")
            return urls
            
        except subprocess.TimeoutExpired:
            self.logger.error("[-] hakrawler timed out")
            return []
        except Exception as e:
            self.logger.error(f"[-] Error collecting with hakrawler: {e}")
            return []
    
    def _autonomous_discovery(self) -> List[str]:
        """
        Autonomous endpoint discovery for modern web applications.
        
        When historical sources return nothing (new domains, SPA apps, etc.),
        a real pentester would probe common paths and API routes.
        
        Returns:
            List of discovered URLs
            
        Design Decision: AUTONOMOUS PENTESTER BEHAVIOR
        Don't give up just because Wayback/gau found nothing.
        Try common paths that modern web apps typically expose.
        """
        self.logger.info("[*] Attempting autonomous endpoint discovery...")
        
        discovered = []
        
        # Common API paths to probe
        common_paths = [
            # API routes
            '/api',
            '/api/v1',
            '/api/v2',
            '/api/users',
            '/api/products',
            '/api/data',
            '/api/search',
            '/api/auth',
            # Admin paths
            '/admin',
            '/admin/users',
            '/administrator',
            # Common app paths
            '/search',
            '/products',
            '/users',
            '/login',
            '/dashboard',
            '/profile',
            '/settings',
            # Data paths
            '/data',
            '/export',
            '/report',
            '/list',
            # Legacy paths
            '/index.php',
            '/page.php',
            '/search.php',
            '/user.php',
            '/product.php',
        ]
        
        # Try both HTTP and HTTPS
        for scheme in ['https', 'http']:
            for path in common_paths:
                url = f"{scheme}://{self.config.domain}{path}"
                
                # Quick HEAD request to see if endpoint exists
                try:
                    result = subprocess.run(
                        ['curl', '-sI', '-m', '3', url],
                        capture_output=True,
                        text=True,
                        timeout=5
                    )
                    
                    # Check for 200, 301, 302 (accessible endpoints)
                    if any(code in result.stdout for code in ['200', '301', '302']):
                        discovered.append(url)
                        self.logger.debug(f"[+] Discovered: {url}")
                        
                        # Only use HTTPS if it works, skip HTTP for same path
                        if scheme == 'https':
                            break
                    
                except (subprocess.TimeoutExpired, Exception):
                    continue
        
        if discovered:
            self.logger.info(f"[+] Autonomous discovery: {len(discovered)} endpoints found")
        else:
            self.logger.warning("[-] Autonomous discovery found no accessible endpoints")
        
        return discovered
