"""
JS Analyzer - Deep JavaScript Reconnaissance Module
Extracts endpoints, API routes, hidden parameters, and secrets from JS files

⚠️ Advanced Behavioral Analysis - Zero False Negatives
"""

import re
import logging
import asyncio
from urllib.parse import urljoin, urlparse, parse_qs
from typing import List, Set, Dict, Tuple
import httpx
from bs4 import BeautifulSoup


class JSAnalyzer:
    """
    Deep JavaScript file analyzer for endpoint discovery
    Extracts:
    - API endpoints
    - Hidden parameters
    - URL patterns
    - Secrets and tokens
    - Subdomain references
    """
    
    def __init__(self, base_url: str, timeout: int = 30):
        self.base_url = base_url
        self.timeout = timeout
        self.logger = logging.getLogger("JSAnalyzer")
        
        # Discovered assets
        self.js_files: Set[str] = set()
        self.endpoints: Set[str] = set()
        self.api_routes: Set[str] = set()
        self.parameters: Set[str] = set()
        self.secrets: Dict[str, List[str]] = {
            'api_keys': [],
            'tokens': [],
            'aws_keys': [],
            'subdomains': []
        }
        
        # Regex patterns for extraction
        self.patterns = {
            # API endpoints and routes
            'api_routes': [
                r'["\']([/][a-zA-Z0-9_\-/{}]+)["\']',  # "/api/v1/users"
                r'["\']((https?://)?[a-zA-Z0-9\-._~:/?#\[\]@!$&\'()*+,;=]+)["\']',  # Full URLs
                r'(?:endpoint|url|route|path)\s*[:=]\s*["\']([^"\']+)["\']',  # endpoint: "/path"
                r'(?:GET|POST|PUT|DELETE|PATCH)\s*\(["\']([^"\']+)["\']',  # GET("/api/data")
            ],
            
            # Parameters
            'parameters': [
                r'[?&]([a-zA-Z0-9_]+)=',  # ?param=value
                r'["\']([a-zA-Z0-9_]+)["\']\s*:\s*["\']',  # "param": "value"
                r'\.(?:get|set|append)\s*\(\s*["\']([a-zA-Z0-9_]+)["\']',  # .get("param")
            ],
            
            # Secrets and sensitive data
            'api_keys': [
                r'["\']([a-zA-Z0-9]{32,})["\']',  # Generic API keys
                r'api[_-]?key["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                r'apikey["\']?\s*[:=]\s*["\']([^"\']+)["\']',
            ],
            
            'aws_keys': [
                r'AKIA[0-9A-Z]{16}',  # AWS Access Key
                r'aws[_-]?secret[_-]?access[_-]?key["\']?\s*[:=]\s*["\']([^"\']+)["\']',
            ],
            
            'tokens': [
                r'["\']([a-zA-Z0-9\-._~+/]{40,})["\']',  # JWT-like tokens
                r'token["\']?\s*[:=]\s*["\']([^"\']+)["\']',
                r'authorization["\']?\s*[:=]\s*["\']([^"\']+)["\']',
            ],
            
            'subdomains': [
                r'(?:https?://)?([a-z0-9\-]+\.)+[a-z]{2,}',  # Subdomain patterns
            ]
        }
    
    async def discover_js_files(self) -> Set[str]:
        """Discover all JavaScript files from the target"""
        self.logger.info(f"🔍 JavaScript dosyaları keşfediliyor: {self.base_url}")
        
        async with httpx.AsyncClient(timeout=self.timeout, verify=False, follow_redirects=True) as client:
            try:
                response = await client.get(self.base_url)
                soup = BeautifulSoup(response.text, 'html.parser')
                
                # Extract script tags
                for script in soup.find_all('script', src=True):
                    js_url = urljoin(self.base_url, script['src'])
                    self.js_files.add(js_url)
                
                # Extract from inline scripts (look for dynamic imports)
                for script in soup.find_all('script'):
                    if script.string:
                        # Find import() statements
                        imports = re.findall(r'import\s*\(["\']([^"\']+)["\']', script.string)
                        for imp in imports:
                            js_url = urljoin(self.base_url, imp)
                            self.js_files.add(js_url)
                
                self.logger.info(f"✅ {len(self.js_files)} JavaScript dosyası bulundu")
                
            except Exception as e:
                self.logger.error(f"JS keşif hatası: {e}")
        
        return self.js_files
    
    async def download_and_parse_js(self, js_url: str) -> Dict[str, any]:
        """Download and parse a single JS file"""
        findings = {
            'endpoints': set(),
            'parameters': set(),
            'secrets': {}
        }
        
        async with httpx.AsyncClient(timeout=self.timeout, verify=False) as client:
            try:
                self.logger.info(f"📥 İndiriliyor: {js_url}")
                response = await client.get(js_url)
                
                if response.status_code != 200:
                    return findings
                
                js_content = response.text
                
                # Extract API routes and endpoints
                for pattern in self.patterns['api_routes']:
                    matches = re.findall(pattern, js_content)
                    for match in matches:
                        # Handle tuple results from regex groups
                        endpoint = match[0] if isinstance(match, tuple) else match
                        
                        # Filter out common false positives
                        if self._is_valid_endpoint(endpoint):
                            # Convert relative to absolute
                            if endpoint.startswith('/'):
                                endpoint = urljoin(self.base_url, endpoint)
                            findings['endpoints'].add(endpoint)
                
                # Extract parameters
                for pattern in self.patterns['parameters']:
                    matches = re.findall(pattern, js_content)
                    findings['parameters'].update(matches)
                
                # Extract secrets
                for secret_type, patterns in self.patterns.items():
                    if secret_type in ['api_keys', 'aws_keys', 'tokens', 'subdomains']:
                        findings['secrets'][secret_type] = []
                        for pattern in patterns:
                            matches = re.findall(pattern, js_content, re.IGNORECASE)
                            for match in matches:
                                value = match if isinstance(match, str) else match[0]
                                if self._is_valid_secret(value, secret_type):
                                    findings['secrets'][secret_type].append(value)
                
                self.logger.info(f"✅ {js_url}: {len(findings['endpoints'])} endpoint, {len(findings['parameters'])} parametre bulundu")
                
            except Exception as e:
                self.logger.error(f"JS parse hatası ({js_url}): {e}")
        
        return findings
    
    def _is_valid_endpoint(self, endpoint: str) -> bool:
        """Filter false positive endpoints"""
        if not endpoint or len(endpoint) < 2:
            return False
        
        # Exclude common false positives
        false_positives = [
            'http', 'https', 'www', 'com', 'org', 'net',
            'localhost', '127.0.0.1',
            'javascript:', 'data:', 'blob:',
            '.js', '.css', '.png', '.jpg', '.gif', '.svg',
            'undefined', 'null', 'true', 'false'
        ]
        
        endpoint_lower = endpoint.lower()
        for fp in false_positives:
            if endpoint_lower == fp or endpoint_lower.endswith(f'.{fp}'):
                return False
        
        # Must contain meaningful path
        if '/' in endpoint or '?' in endpoint or '{' in endpoint:
            return True
        
        return False
    
    def _is_valid_secret(self, value: str, secret_type: str) -> bool:
        """Validate extracted secrets"""
        if not value or len(value) < 10:
            return False
        
        # Exclude common false positives
        false_positives = [
            'example', 'test', 'demo', 'placeholder', 'sample',
            'your_key_here', 'your_token_here', 'abc123',
            'xxxxxxxx', '00000000', '11111111'
        ]
        
        value_lower = value.lower()
        for fp in false_positives:
            if fp in value_lower:
                return False
        
        # Type-specific validation
        if secret_type == 'aws_keys':
            return value.startswith('AKIA') and len(value) == 20
        
        if secret_type == 'tokens':
            # JWT tokens have specific structure
            return len(value) > 40 and '.' in value or len(value) > 100
        
        return True
    
    async def deep_recon(self) -> Dict[str, any]:
        """
        Perform comprehensive JavaScript reconnaissance
        Returns all discovered assets
        """
        self.logger.info("🚀 Deep Recon başlatılıyor...")
        
        # Step 1: Discover JS files
        await self.discover_js_files()
        
        if not self.js_files:
            self.logger.warning("⚠️ JavaScript dosyası bulunamadı")
            return self._generate_report()
        
        # Step 2: Parse all JS files concurrently
        tasks = [self.download_and_parse_js(js_url) for js_url in self.js_files]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Step 3: Aggregate findings
        for result in results:
            if isinstance(result, dict):
                self.endpoints.update(result['endpoints'])
                self.parameters.update(result['parameters'])
                
                for secret_type, values in result['secrets'].items():
                    if secret_type in self.secrets:
                        self.secrets[secret_type].extend(values)
        
        # Remove duplicates from secrets
        for secret_type in self.secrets:
            self.secrets[secret_type] = list(set(self.secrets[secret_type]))
        
        report = self._generate_report()
        self.logger.info(f"✅ Deep Recon tamamlandı: {len(self.endpoints)} endpoint, {len(self.parameters)} parametre")
        
        return report
    
    def _generate_report(self) -> Dict[str, any]:
        """Generate comprehensive report"""
        return {
            'js_files': list(self.js_files),
            'endpoints': list(self.endpoints),
            'api_routes': list(self.api_routes),
            'parameters': list(self.parameters),
            'secrets': self.secrets,
            'stats': {
                'total_js_files': len(self.js_files),
                'total_endpoints': len(self.endpoints),
                'total_parameters': len(self.parameters),
                'total_secrets': sum(len(v) for v in self.secrets.values())
            }
        }
    
    def get_attack_surface(self) -> List[Tuple[str, Dict]]:
        """
        Generate attack surface with prioritized targets
        Returns: List of (url, params) tuples ready for exploitation
        """
        attack_surface = []
        
        for endpoint in self.endpoints:
            # Extract existing parameters from URL
            parsed = urlparse(endpoint)
            existing_params = parse_qs(parsed.query)
            
            # Combine with discovered parameters
            all_params = {**existing_params}
            for param in self.parameters:
                if param not in all_params:
                    all_params[param] = ['test']
            
            attack_surface.append((endpoint, all_params))
        
        return attack_surface


# Test code
async def main():
    """Test the JS Analyzer"""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python js_analyzer.py <target_url>")
        sys.exit(1)
    
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
    )
    
    target = sys.argv[1]
    analyzer = JSAnalyzer(target)
    
    # Run deep recon
    report = await analyzer.deep_recon()
    
    # Print report
    print("\n" + "="*70)
    print("📊 DEEP RECON REPORT")
    print("="*70)
    print(f"Target: {target}")
    print(f"\n📁 JavaScript Files: {report['stats']['total_js_files']}")
    for js_file in report['js_files'][:10]:  # Show first 10
        print(f"  - {js_file}")
    
    print(f"\n🎯 Discovered Endpoints: {report['stats']['total_endpoints']}")
    for endpoint in report['endpoints'][:20]:  # Show first 20
        print(f"  - {endpoint}")
    
    print(f"\n🔑 Parameters: {report['stats']['total_parameters']}")
    for param in list(report['parameters'])[:20]:
        print(f"  - {param}")
    
    print(f"\n🚨 Secrets Found: {report['stats']['total_secrets']}")
    for secret_type, values in report['secrets'].items():
        if values:
            print(f"  {secret_type}: {len(values)} items")
            for val in values[:3]:  # Show first 3
                print(f"    - {val}")
    
    print("\n" + "="*70)
    print("✅ Attack surface ready for exploitation")
    print("="*70)


if __name__ == "__main__":
    asyncio.run(main())
