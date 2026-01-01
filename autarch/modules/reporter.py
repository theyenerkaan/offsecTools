"""
Report Generation Module
=======================

Generates structured reports in multiple formats.
"""

import logging
import json
import csv
from typing import List
from pathlib import Path
from datetime import datetime

from modules.sqlmap_scanner import ScanResult


class Reporter:
    """Generates scan reports in various formats."""
    
    def __init__(self, output_dir: Path):
        """
        Initialize reporter.
        
        Args:
            output_dir: Output directory for reports
        """
        self.output_dir = output_dir
        self.logger = logging.getLogger("sqli_recon.reporter")
    
    def generate(self, results: List[ScanResult], all_urls: List[str]):
        """
        Generate comprehensive reports.
        
        Args:
            results: List of scan results
            all_urls: All URLs that were tested
        """
        self.logger.info("[*] Generating reports...")
        
        # JSON report (most detailed)
        self._generate_json(results)
        
        # CSV report (for spreadsheet analysis)
        self._generate_csv(results)
        
        # Text report (human-readable summary)
        self._generate_text(results, all_urls)
        
        # Vulnerable URLs only (for further testing)
        self._generate_vulnerable_list(results)
        
        self.logger.info(f"[+] Reports saved to {self.output_dir}")
    
    def _generate_json(self, results: List[ScanResult]):
        """Generate detailed JSON report."""
        report_file = self.output_dir / "scan_results.json"
        
        report_data = {
            "scan_date": datetime.now().isoformat(),
            "total_tested": len(results),
            "vulnerable": len([r for r in results if r.vulnerable]),
            "results": [
                {
                    "url": r.url,
                    "vulnerable": r.vulnerable,
                    "injection_points": r.injection_points,
                    "dbms": r.dbms,
                    "error": r.error,
                    "exit_code": r.exit_code
                }
                for r in results
            ]
        }
        
        with open(report_file, 'w') as f:
            json.dump(report_data, f, indent=2)
        
        self.logger.info(f"    └─> JSON: {report_file}")
    
    def _generate_csv(self, results: List[ScanResult]):
        """Generate CSV report for spreadsheet analysis."""
        report_file = self.output_dir / "scan_results.csv"
        
        with open(report_file, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow([
                "URL",
                "Vulnerable",
                "Injection Points",
                "DBMS",
                "Error",
                "Exit Code"
            ])
            
            for r in results:
                writer.writerow([
                    r.url,
                    "YES" if r.vulnerable else "NO",
                    ", ".join(r.injection_points) if r.injection_points else "",
                    r.dbms or "",
                    r.error or "",
                    r.exit_code
                ])
        
        self.logger.info(f"    └─> CSV: {report_file}")
    
    def _generate_text(self, results: List[ScanResult], all_urls: List[str]):
        """Generate human-readable text report."""
        report_file = self.output_dir / "scan_report.txt"
        
        with open(report_file, 'w') as f:
            f.write("=" * 80 + "\n")
            f.write("SQL INJECTION SCAN REPORT\n")
            f.write("=" * 80 + "\n")
            f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Total URLs Tested: {len(results)}\n")
            f.write(f"Vulnerable: {len([r for r in results if r.vulnerable])}\n")
            f.write(f"Errors: {len([r for r in results if r.error])}\n")
            f.write("\n")
            
            # Vulnerable endpoints
            vulnerable = [r for r in results if r.vulnerable]
            if vulnerable:
                f.write("=" * 80 + "\n")
                f.write("VULNERABLE ENDPOINTS\n")
                f.write("=" * 80 + "\n")
                for r in vulnerable:
                    f.write(f"\nURL: {r.url}\n")
                    f.write(f"Injectable Parameters: {', '.join(r.injection_points)}\n")
                    if r.dbms:
                        f.write(f"DBMS: {r.dbms}\n")
                f.write("\n")
            
            # Errors
            errors = [r for r in results if r.error]
            if errors:
                f.write("=" * 80 + "\n")
                f.write("ERRORS\n")
                f.write("=" * 80 + "\n")
                for r in errors:
                    f.write(f"\nURL: {r.url}\n")
                    f.write(f"Error: {r.error}\n")
                f.write("\n")
            
            # Not vulnerable (summary only)
            not_vulnerable = [r for r in results if not r.vulnerable and not r.error]
            if not_vulnerable:
                f.write("=" * 80 + "\n")
                f.write(f"NOT VULNERABLE ({len(not_vulnerable)} endpoints)\n")
                f.write("=" * 80 + "\n")
                f.write("See scan_results.csv for full list\n")
        
        self.logger.info(f"    └─> Text Report: {report_file}")
    
    def _generate_vulnerable_list(self, results: List[ScanResult]):
        """Generate list of vulnerable URLs only."""
        vulnerable = [r.url for r in results if r.vulnerable]
        
        if vulnerable:
            report_file = self.output_dir / "vulnerable_urls.txt"
            with open(report_file, 'w') as f:
                f.write("\n".join(vulnerable))
            
            self.logger.info(f"    └─> Vulnerable URLs: {report_file}")
