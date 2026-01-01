#!/usr/bin/env python3
"""
SQL Injection Reconnaissance & Detection Tool
==============================================

A professional offensive security tool that combines historical endpoint
discovery with intelligent SQL injection testing.

Author: Kaan
Purpose: Professional pentesting reconnaissance with verified detection
"""

import argparse
import logging
import sys
from pathlib import Path
from typing import List

from core.logger import setup_logger
from core.config import Config
from modules.url_collector import URLCollector
from modules.url_filter import URLFilter
from modules.sqlmap_scanner import SQLMapScanner
from modules.reporter import Reporter


def parse_arguments():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="SQL Injection Reconnaissance & Detection Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -d example.com
  %(prog)s -d example.com --level 2 --risk 2
  %(prog)s -d example.com --skip-wayback --use-gau
  %(prog)s -u "http://example.com/page.php?id=1"
        """
    )
    
    # Target specification
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "-d", "--domain",
        help="Target domain for reconnaissance"
    )
    target_group.add_argument(
        "-u", "--url",
        help="Single URL to test"
    )
    target_group.add_argument(
        "-l", "--list",
        help="File containing list of URLs to test"
    )
    
    # Collection options
    parser.add_argument(
        "--skip-wayback",
        action="store_true",
        help="Skip WaybackURLs collection"
    )
    parser.add_argument(
        "--use-gau",
        action="store_true",
        help="Use gau for URL collection"
    )
    parser.add_argument(
        "--use-hakrawler",
        action="store_true",
        help="Use hakrawler for URL collection"
    )
    
    # SQLMap options
    parser.add_argument(
        "--level",
        type=int,
        default=1,
        choices=[1, 2, 3, 4, 5],
        help="SQLMap level (1-5, default: 1)"
    )
    parser.add_argument(
        "--risk",
        type=int,
        default=1,
        choices=[1, 2, 3],
        help="SQLMap risk (1-3, default: 1)"
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=5,
        help="Number of concurrent sqlmap tests (default: 5)"
    )
    parser.add_argument(
        "--skip-scan",
        action="store_true",
        help="Only collect URLs, don't scan"
    )
    
    # Output options
    parser.add_argument(
        "-o", "--output",
        default="results",
        help="Output directory (default: results)"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose logging"
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug logging"
    )
    
    return parser.parse_args()


def main():
    """Main execution flow."""
    args = parse_arguments()
    
    # Setup logging
    log_level = logging.DEBUG if args.debug else (logging.INFO if args.verbose else logging.WARNING)
    logger = setup_logger(log_level)
    
    logger.info("=" * 70)
    logger.info("SQL Injection Reconnaissance & Detection Tool")
    logger.info("=" * 70)
    
    # Initialize configuration
    config = Config(args)
    
    # Create output directory
    output_dir = Path(args.output)
    output_dir.mkdir(exist_ok=True)
    logger.info(f"Output directory: {output_dir.absolute()}")
    
    try:
        # Step 1: Collect URLs
        logger.info("\n[*] Phase 1: URL Collection")
        collector = URLCollector(config)
        raw_urls = collector.collect()
        logger.info(f"[+] Collected {len(raw_urls)} raw URLs")
        
        if not raw_urls:
            logger.error("[-] No URLs collected. Exiting.")
            return 1
        
        # Step 2: Filter and normalize URLs
        logger.info("\n[*] Phase 2: URL Filtering & Normalization")
        url_filter = URLFilter(config)
        filtered_urls = url_filter.filter(raw_urls)
        logger.info(f"[+] {len(filtered_urls)} potentially vulnerable URLs after filtering")
        
        if not filtered_urls:
            logger.warning("[-] No potentially vulnerable URLs found after filtering")
            return 1
        
        # Save filtered URLs
        urls_file = output_dir / "filtered_urls.txt"
        with open(urls_file, "w") as f:
            f.write("\n".join(filtered_urls))
        logger.info(f"[+] Saved filtered URLs to {urls_file}")
        
        # Step 3: SQLMap scanning
        if args.skip_scan:
            logger.info("\n[*] Skipping SQLMap scan (--skip-scan enabled)")
            return 0
        
        logger.info("\n[*] Phase 3: SQL Injection Detection")
        scanner = SQLMapScanner(config, output_dir)
        results = scanner.scan(filtered_urls)
        
        # Step 4: Generate report
        logger.info("\n[*] Phase 4: Report Generation")
        reporter = Reporter(output_dir)
        reporter.generate(results, filtered_urls)
        
        # Summary
        logger.info("\n" + "=" * 70)
        logger.info("SCAN SUMMARY")
        logger.info("=" * 70)
        logger.info(f"Total URLs collected: {len(raw_urls)}")
        logger.info(f"URLs tested: {len(filtered_urls)}")
        logger.info(f"Vulnerable endpoints: {len([r for r in results if r.vulnerable])}")
        logger.info(f"Not vulnerable: {len([r for r in results if not r.vulnerable and not r.error])}")
        logger.info(f"Errors: {len([r for r in results if r.error])}")
        logger.info("=" * 70)
        
        return 0
        
    except KeyboardInterrupt:
        logger.warning("\n[!] Scan interrupted by user")
        return 130
    except Exception as e:
        logger.error(f"[-] Fatal error: {e}", exc_info=args.debug)
        return 1


if __name__ == "__main__":
    sys.exit(main())
