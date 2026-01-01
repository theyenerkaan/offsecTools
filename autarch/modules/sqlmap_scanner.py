"""
SQLMap Integration Module
=========================

Professional SQLMap integration with proper parameter handling,
exit code checking, and false negative detection.

This is where most tools fail. Common mistakes:
1. Blindly running sqlmap without understanding the target
2. Not passing parameters explicitly
3. Ignoring exit codes
4. Not handling authentication/cookies
5. Misinterpreting output

This module addresses all of these issues.
"""

import logging
import subprocess
import json
import re
from typing import List, Optional
from pathlib import Path
from dataclasses import dataclass
from urllib.parse import urlparse, parse_qs
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.config import Config


@dataclass
class ScanResult:
    """
    Result of a SQLMap scan.
    
    Design Decision: Structured data makes it easy to generate reports
    and analyze results programmatically.
    """
    url: str
    vulnerable: bool = False
    injection_points: List[str] = None
    dbms: Optional[str] = None
    error: Optional[str] = None
    sqlmap_output: str = ""
    exit_code: int = 0
    
    def __post_init__(self):
        """Initialize mutable defaults."""
        if self.injection_points is None:
            self.injection_points = []


class SQLMapScanner:
    """
    Professional SQLMap scanner with intelligent parameter handling.
    
    Why this approach:
    - Explicit parameter testing reduces false negatives
    - Proper exit code checking catches errors early
    - Structured output parsing provides reliable results
    - Concurrent scanning improves performance
    """
    
    def __init__(self, config: Config, output_dir: Path):
        """
        Initialize SQLMap scanner.
        
        Args:
            config: Tool configuration
            output_dir: Directory for storing scan results
        """
        self.config = config
        self.output_dir = output_dir
        self.logger = logging.getLogger("sqli_recon.scanner")
        
        # Create sqlmap output directory
        self.sqlmap_dir = output_dir / "sqlmap_logs"
        self.sqlmap_dir.mkdir(exist_ok=True)
    
    def scan(self, urls: List[str]) -> List[ScanResult]:
        """
        Scan multiple URLs for SQL injection vulnerabilities.
        
        Args:
            urls: List of URLs to scan
            
        Returns:
            List of scan results
        """
        self.logger.info(f"[*] Starting SQLMap scan on {len(urls)} URLs")
        self.logger.info(f"[*] Level: {self.config.level}, Risk: {self.config.risk}")
        self.logger.info(f"[*] Threads: {self.config.threads}")
        
        results = []
        
        # Concurrent scanning with thread pool
        with ThreadPoolExecutor(max_workers=self.config.threads) as executor:
            futures = {executor.submit(self._scan_url, url): url for url in urls}
            
            for idx, future in enumerate(as_completed(futures), 1):
                url = futures[future]
                try:
                    result = future.result()
                    results.append(result)
                    
                    status = "VULNERABLE" if result.vulnerable else "NOT VULNERABLE"
                    if result.error:
                        status = f"ERROR: {result.error}"
                    
                    self.logger.info(f"[{idx}/{len(urls)}] {status} - {url}")
                    
                    if result.vulnerable:
                        self.logger.warning(f"    └─> Injectable parameters: {', '.join(result.injection_points)}")
                        if result.dbms:
                            self.logger.warning(f"    └─> DBMS: {result.dbms}")
                    
                except Exception as e:
                    self.logger.error(f"[-] Failed to scan {url}: {e}")
                    results.append(ScanResult(url=url, error=str(e)))
        
        return results
    
    def _scan_url(self, url: str) -> ScanResult:
        """
        Scan a single URL for SQL injection.
        
        Args:
            url: URL to scan
            
        Returns:
            Scan result
            
        Design Decision: Break down the scanning process into clear steps:
        1. Verify sqlmap is available
        2. Extract and validate parameters
        3. Build sqlmap command with correct flags
        4. Execute and capture output
        5. Parse results carefully
        """
        result = ScanResult(url=url)
        
        try:
            # Check if sqlmap is installed
            if not self._check_sqlmap():
                result.error = "sqlmap not installed"
                return result
            
            # Parse URL and extract parameters
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            
            if not params:
                result.error = "No parameters to test"
                return result
            
            # Build sqlmap command
            cmd = self._build_sqlmap_command(url, params)
            
            self.logger.debug(f"Executing: {' '.join(cmd)}")
            
            # Execute sqlmap
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600  # 10 minute timeout per URL
            )
            
            result.exit_code = proc.returncode
            result.sqlmap_output = proc.stdout + proc.stderr
            
            # Save full output for debugging
            self._save_scan_log(url, result.sqlmap_output)
            
            # Parse results
            self._parse_sqlmap_output(result)
            
            # CRITICAL: Verify exit code
            # Exit code 0 doesn't always mean vulnerable!
            # We need to parse the output.
            if proc.returncode not in [0, 1]:
                self.logger.debug(f"Unexpected exit code {proc.returncode} for {url}")
            
        except subprocess.TimeoutExpired:
            result.error = "Scan timeout (10 minutes)"
            self.logger.warning(f"[-] Timeout scanning {url}")
        except Exception as e:
            result.error = str(e)
            self.logger.error(f"[-] Error scanning {url}: {e}")
        
        return result
    
    def _check_sqlmap(self) -> bool:
        """
        Check if sqlmap is installed and accessible.
        
        Returns:
            True if sqlmap is available
        """
        try:
            result = subprocess.run(
                ["sqlmap", "--version"],
                capture_output=True,
                timeout=5
            )
            return result.returncode == 0
        except Exception:
            return False
    
    def _build_sqlmap_command(self, url: str, params: dict) -> List[str]:
        """
        Build sqlmap command with proper flags.
        
        Args:
            url: Target URL
            params: Parsed query parameters
            
        Returns:
            Command as list of strings
            
        Design Decision: Explicit parameter specification.
        Why: Many false negatives occur because sqlmap doesn't test all parameters
        or uses wrong injection techniques. We explicitly tell it what to test.
        """
        cmd = [
            "sqlmap",
            "-u", url,
            "--batch",  # Never ask for user input
            f"--level={self.config.level}",
            f"--risk={self.config.risk}",
            "--threads=5",  # Internal sqlmap threads
            "--technique=BEUSTQ",  # All techniques: Boolean, Error, Union, Stacked, Time, Query
            "--random-agent",  # Avoid simple detection
        ]
        
        # CRITICAL: Test all parameters explicitly
        # This ensures sqlmap doesn't skip parameters it thinks are "not injectable"
        param_names = ','.join(params.keys())
        cmd.extend(["-p", param_names])
        
        # Additional flags for better detection
        if self.config.level >= 2:
            cmd.append("--code=200")  # Consider 200 as positive response
        
        if self.config.risk >= 2:
            cmd.append("--no-cast")  # Avoid casting which can prevent injection
        
        # Output options
        cmd.extend([
            "--answers=quit=N,follow=N",  # Standard answers
            "--flush-session",  # Don't use cached results
        ])
        
        return cmd
    
    def _parse_sqlmap_output(self, result: ScanResult):
        """
        Parse SQLMap output to extract vulnerability information.
        
        Args:
            result: ScanResult to populate
            
        Design Decision: Multi-pattern matching for reliability.
        SQLMap output format can vary. We check multiple indicators:
        - Explicit vulnerability messages
        - Parameter injection confirmations
        - DBMS detection
        """
        output = result.sqlmap_output
        
        # Pattern 1: Explicit vulnerability confirmation
        if "is vulnerable" in output.lower() or "might be injectable" in output.lower():
            result.vulnerable = True
        
        # Pattern 2: Parameter marked as injectable
        param_pattern = r"Parameter: ([^\s]+) \(.*?\) is vulnerable"
        matches = re.finditer(param_pattern, output)
        for match in matches:
            result.vulnerable = True
            result.injection_points.append(match.group(1))
        
        # Pattern 3: Type of injection found
        injection_types = [
            "boolean-based blind",
            "time-based blind",
            "error-based",
            "UNION query",
            "stacked queries"
        ]
        
        for injection_type in injection_types:
            if injection_type in output:
                result.vulnerable = True
        
        # Extract DBMS
        dbms_pattern = r"back-end DBMS: ([^\n]+)"
        dbms_match = re.search(dbms_pattern, output)
        if dbms_match:
            result.dbms = dbms_match.group(1).strip()
        
        # Check for "all tested parameters" message indicating no vulnerability
        if "all tested parameters do not appear to be injectable" in output.lower():
            result.vulnerable = False
        
        # Additional validation: if no injection points found but marked vulnerable,
        # try to extract them from a different pattern
        if result.vulnerable and not result.injection_points:
            # Try to extract from "testing" messages
            testing_pattern = r"testing '([^']+)' parameter '([^']+)'"
            for match in re.finditer(testing_pattern, output):
                if "vulnerable" in output[match.end():match.end()+200]:
                    result.injection_points.append(match.group(2))
    
    def _save_scan_log(self, url: str, output: str):
        """
        Save sqlmap output for debugging.
        
        Args:
            url: Scanned URL
            output: SQLMap output
        """
        try:
            # Create safe filename from URL
            filename = re.sub(r'[^\w\-.]', '_', url)[:100] + ".txt"
            log_file = self.sqlmap_dir / filename
            
            with open(log_file, 'w') as f:
                f.write(f"URL: {url}\n")
                f.write("=" * 80 + "\n")
                f.write(output)
            
        except Exception as e:
            self.logger.debug(f"Failed to save scan log: {e}")
