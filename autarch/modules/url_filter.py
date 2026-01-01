"""
URL Filtering & Normalization Module
===================================

CRITICAL ENHANCEMENT: Autonomous parameter injection.
"""

import logging
from typing import List, Set
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, ParseResult
from core.config import Config


class URLFilter:
    """Filters and normalizes URLs with autonomous parameter injection."""
    
    STATIC_EXTENSIONS = {
        '.jpg', '.jpeg', '.png', '.gif', '.svg', '.ico', '.webp', '.bmp',
        '.css', '.js', '.jsx', '.ts', '.tsx', '.scss', '.sass', '.less',
        '.woff', '.woff2', '.ttf', '.eot', '.otf',
        '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
        '.mp4', '.mp3', '.avi', '.mov', '.wmv', '.flv', '.wav',
        '.zip', '.tar', '.gz', '.rar', '.7z',
        '.xml', '.json', '.txt', '.csv', '.log', '.map',
    }
    
    SYNTHETIC_PARAMS = ['id', 'page', 'search', 'q', 'query', 'cat', 'category', 'sort', 'filter']
    
    def __init__(self, config: Config):
        self.config = config
        self.logger = logging.getLogger("sqli_recon.filter")
    
    def filter(self, urls: List[str]) -> List[str]:
        """Filter and normalize URLs with autonomous parameter injection."""
        self.logger.info(f"[*] Filtering {len(urls)} URLs...")
        
        filtered: Set[str] = set()
        stats = {'invalid': 0, 'static': 0, 'with_params': 0, 'injected_params': 0, 'endpoints_discovered': 0}
        base_urls_seen: Set[str] = set()
        
        for url in urls:
            if not url or not url.startswith(('http://', 'https://')):
                stats['invalid'] += 1
                continue
            
            try:
                parsed = urlparse(url)
            except Exception:
                stats['invalid'] += 1
                continue
            
            if self._is_static_file(parsed.path):
                stats['static'] += 1
                continue
            
            base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            
            if parsed.query:
                normalized = self._normalize_url(parsed)
                filtered.add(normalized)
                stats['with_params'] += 1
                base_urls_seen.add(base_url)
                continue
            
            if base_url not in base_urls_seen:
                injected_urls = self._inject_synthetic_parameters(parsed)
                filtered.update(injected_urls)
                stats['injected_params'] += len(injected_urls)
                stats['endpoints_discovered'] += 1
                base_urls_seen.add(base_url)
        
        self.logger.info(f"[+] Filtering results:")
        self.logger.info(f"    - Invalid URLs: {stats['invalid']}")
        self.logger.info(f"    - Static files: {stats['static']}")
        self.logger.info(f"    - URLs with parameters: {stats['with_params']}")
        self.logger.info(f"    - Synthetic parameters injected: {stats['injected_params']}")
        self.logger.info(f"    - Endpoints discovered: {stats['endpoints_discovered']}")
        self.logger.info(f"    - Total testable URLs: {len(filtered)}")
        
        return sorted(list(filtered))
    
    def _inject_synthetic_parameters(self, parsed: ParseResult) -> List[str]:
        """Inject synthetic parameters into parameterless URLs."""
        injected = []
        for param_name in self.SYNTHETIC_PARAMS:
            test_value = '1' if param_name in ['id', 'page', 'cat'] else 'test'
            url_with_param = urlunparse((
                parsed.scheme.lower(),
                parsed.netloc.lower(),
                parsed.path,
                '',
                f'{param_name}={test_value}',
                ''
            ))
            injected.append(url_with_param)
        
        self.logger.debug(f"Injected {len(injected)} synthetic parameters for {parsed.path}")
        return injected
    
    def _is_static_file(self, path: str) -> bool:
        path_lower = path.lower()
        return any(path_lower.endswith(ext) for ext in self.STATIC_EXTENSIONS)
    
    def _normalize_url(self, parsed) -> str:
        params = parse_qs(parsed.query, keep_blank_values=True)
        sorted_params = sorted(params.items())
        query_string = urlencode(sorted_params, doseq=True)
        normalized = urlunparse((
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            parsed.path,
            parsed.params,
            query_string,
            ''
        ))
        return normalized
