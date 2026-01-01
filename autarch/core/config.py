"""
Configuration Management
=======================

Centralized configuration for the entire tool.
"""

from dataclasses import dataclass
from typing import Optional


@dataclass
class Config:
    """
    Tool configuration derived from command line arguments.
    
    Design Decision: Using dataclass for type safety and clarity.
    All configuration in one place makes the tool more maintainable.
    """
    
    # Target
    domain: Optional[str] = None
    url: Optional[str] = None
    url_list_file: Optional[str] = None
    
    # Collection settings
    skip_wayback: bool = False
    use_gau: bool = False
    use_hakrawler: bool = False
    
    # SQLMap settings
    level: int = 1
    risk: int = 1
    threads: int = 5
    skip_scan: bool = False
    
    # Output settings
    output_dir: str = "results"
    verbose: bool = False
    debug: bool = False
    
    def __init__(self, args):
        """Initialize config from argparse namespace."""
        self.domain = args.domain
        self.url = args.url
        self.url_list_file = args.list
        
        self.skip_wayback = args.skip_wayback
        self.use_gau = args.use_gau
        self.use_hakrawler = args.use_hakrawler
        
        self.level = args.level
        self.risk = args.risk
        self.threads = args.threads
        self.skip_scan = args.skip_scan
        
        self.output_dir = args.output
        self.verbose = args.verbose
        self.debug = args.debug
