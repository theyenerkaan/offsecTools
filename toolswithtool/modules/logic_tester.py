"""
Logic Tester - IDOR & Broken Authentication/Authorization Testing
Detects logical vulnerabilities through behavioral analysis

⚠️ Tests: IDOR, Broken Auth, Privilege Escalation, Parameter Tampering
"""

import asyncio
import logging
import random
from typing import List, Dict, Tuple, Optional, Set
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import httpx
from dataclasses import dataclass


@dataclass
class LogicVulnerability:
    """Logic vulnerability finding"""
    vuln_type: str  # idor, broken_auth, priv_esc, param_tampering
    url: str
    parameter: str
    original_value: str
    tampered_value: str
    confidence: float
    details: str
    evidence: Dict


class LogicTester:
    """
    Logical vulnerability detection engine
    - IDOR (Insecure Direct Object Reference)
    - Broken Authentication
    - Broken Authorization
    - Parameter Tampering
    - Privilege Escalation
    """
    
    def __init__(self, timeout: int = 30):
        self.timeout = timeout
        self.logger = logging.getLogger("LogicTester")
        
        # Common parameter names for user/object IDs
        self.id_params = [
            'id', 'user_id', 'userid', 'user', 'uid',
            'account_id', 'accountid', 'account',
            'profile_id', 'profileid', 'profile',
            'document_id', 'doc_id', 'file_id',
            'order_id', 'orderid', 'invoice_id',
            'message_id', 'msg_id', 'post_id',
            'item_id', 'product_id', 'object_id'
        ]
        
        # Common auth/privilege parameters
        self.auth_params = [
            'role', 'user_role', 'access_level', 'level',
            'privilege', 'permission', 'is_admin', 'admin',
            'is_superuser', 'superuser', 'group', 'type'
        ]
        
        # Privilege escalation values
        self.priv_values = {
            'admin': ['admin', 'administrator', '1', 'true', 'yes'],
            'role': ['admin', 'administrator', 'superuser', 'root', 'owner'],
            'level': ['99', '100', '9999', 'admin', 'super'],
            'is_admin': ['1', 'true', 'yes', 'True'],
            'access_level': ['admin', 'full', 'all', '999']
        }
    
    async def test_idor(self, url: str, method: str = 'GET',
                       headers: Optional[Dict] = None,
                       cookies: Optional[Dict] = None) -> List[LogicVulnerability]:
        """
        Test for IDOR vulnerabilities
        Strategy: Change ID parameters and compare responses
        """
        findings = []
        
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        if not params:
            return findings
        
        self.logger.info(f"🔍 IDOR testi başlatılıyor: {url}")
        
        async with httpx.AsyncClient(timeout=self.timeout, verify=False,
                                     follow_redirects=True) as client:
            
            # Find ID-like parameters
            for param_name in params:
                if any(id_param in param_name.lower() for id_param in self.id_params):
                    original_value = params[param_name][0]
                    
                    # Try to parse as integer
                    try:
                        original_id = int(original_value)
                    except ValueError:
                        continue
                    
                    # Get baseline response
                    try:
                        if method.upper() == 'GET':
                            baseline_resp = await client.get(
                                url,
                                headers=headers,
                                cookies=cookies
                            )
                        else:
                            baseline_resp = await client.post(
                                url,
                                headers=headers,
                                cookies=cookies
                            )
                        
                        baseline_length = len(baseline_resp.text)
                        baseline_status = baseline_resp.status_code
                        
                        # Test adjacent IDs
                        test_ids = [
                            original_id - 1,
                            original_id + 1,
                            original_id - 10,
                            original_id + 10,
                            1,  # First object
                            100,  # Common test ID
                            9999,  # Large ID
                        ]
                        
                        for test_id in test_ids:
                            if test_id == original_id or test_id < 1:
                                continue
                            
                            # Build test URL
                            test_params = params.copy()
                            test_params[param_name] = [str(test_id)]
                            
                            query_string = urlencode(test_params, doseq=True)
                            test_url = urlunparse((
                                parsed.scheme,
                                parsed.netloc,
                                parsed.path,
                                '',
                                query_string,
                                ''
                            ))
                            
                            # Send test request
                            if method.upper() == 'GET':
                                test_resp = await client.get(
                                    test_url,
                                    headers=headers,
                                    cookies=cookies
                                )
                            else:
                                test_resp = await client.post(
                                    test_url,
                                    headers=headers,
                                    cookies=cookies
                                )
                            
                            test_length = len(test_resp.text)
                            test_status = test_resp.status_code
                            
                            # Analyze response
                            # Vulnerable if:
                            # 1. Status is 200 (not 403/401)
                            # 2. Response length is significant (not error page)
                            # 3. Response differs from baseline (different data)
                            
                            if test_status == 200 and test_length > 500:
                                # Calculate similarity
                                length_diff = abs(test_length - baseline_length)
                                length_ratio = length_diff / max(baseline_length, test_length)
                                
                                # If responses differ significantly, likely IDOR
                                if 0.05 < length_ratio < 0.95:  # 5-95% difference
                                    confidence = min(0.95, length_ratio * 1.5)
                                    
                                    vuln = LogicVulnerability(
                                        vuln_type='idor',
                                        url=url,
                                        parameter=param_name,
                                        original_value=str(original_id),
                                        tampered_value=str(test_id),
                                        confidence=confidence,
                                        details=f"Accessible data with ID={test_id} (original={original_id})",
                                        evidence={
                                            'original_status': baseline_status,
                                            'original_length': baseline_length,
                                            'tampered_status': test_status,
                                            'tampered_length': test_length,
                                            'length_difference': length_diff
                                        }
                                    )
                                    
                                    findings.append(vuln)
                                    
                                    self.logger.warning(
                                        f"🚨 IDOR DETECTED: {param_name}={original_id} → {test_id} "
                                        f"({confidence*100:.1f}% confidence)"
                                    )
                                    
                                    # Found IDOR, no need to test more IDs
                                    break
                            
                            await asyncio.sleep(0.3)  # Rate limiting
                    
                    except Exception as e:
                        self.logger.error(f"IDOR test error: {e}")
        
        return findings
    
    async def test_broken_auth(self, url: str, method: str = 'GET',
                               headers: Optional[Dict] = None) -> List[LogicVulnerability]:
        """
        Test for broken authentication by removing/modifying auth tokens
        """
        findings = []
        
        if not headers or 'authorization' not in str(headers).lower():
            return findings
        
        self.logger.info(f"🔐 Broken Auth testi başlatılıyor: {url}")
        
        async with httpx.AsyncClient(timeout=self.timeout, verify=False,
                                     follow_redirects=True) as client:
            try:
                # Get baseline with auth
                baseline_resp = await client.get(url, headers=headers)
                baseline_status = baseline_resp.status_code
                baseline_length = len(baseline_resp.text)
                
                if baseline_status != 200:
                    return findings
                
                # Test 1: No auth header
                no_auth_headers = {k: v for k, v in headers.items() 
                                  if 'authorization' not in k.lower()}
                
                test_resp = await client.get(url, headers=no_auth_headers)
                
                if test_resp.status_code == 200 and len(test_resp.text) > baseline_length * 0.8:
                    vuln = LogicVulnerability(
                        vuln_type='broken_auth',
                        url=url,
                        parameter='Authorization',
                        original_value='<token>',
                        tampered_value='<removed>',
                        confidence=0.95,
                        details="Endpoint accessible without authentication",
                        evidence={
                            'with_auth_status': baseline_status,
                            'without_auth_status': test_resp.status_code,
                            'without_auth_length': len(test_resp.text)
                        }
                    )
                    findings.append(vuln)
                    self.logger.warning("🚨 BROKEN AUTH: Endpoint accessible without token")
                
                # Test 2: Invalid/modified token
                for auth_header in ['Authorization', 'authorization']:
                    if auth_header in headers:
                        invalid_headers = headers.copy()
                        original_token = invalid_headers[auth_header]
                        
                        # Modify token
                        if original_token.startswith('Bearer '):
                            invalid_headers[auth_header] = 'Bearer invalid_token_123'
                        else:
                            invalid_headers[auth_header] = 'invalid_token_123'
                        
                        test_resp = await client.get(url, headers=invalid_headers)
                        
                        if test_resp.status_code == 200:
                            vuln = LogicVulnerability(
                                vuln_type='broken_auth',
                                url=url,
                                parameter=auth_header,
                                original_value=original_token[:20] + '...',
                                tampered_value='invalid_token',
                                confidence=0.90,
                                details="Endpoint accepts invalid authentication token",
                                evidence={
                                    'status': test_resp.status_code,
                                    'length': len(test_resp.text)
                                }
                            )
                            findings.append(vuln)
                            self.logger.warning("🚨 BROKEN AUTH: Invalid token accepted")
            
            except Exception as e:
                self.logger.error(f"Broken auth test error: {e}")
        
        return findings
    
    async def test_privilege_escalation(self, url: str, method: str = 'GET',
                                       headers: Optional[Dict] = None,
                                       cookies: Optional[Dict] = None) -> List[LogicVulnerability]:
        """
        Test for privilege escalation by tampering with role/privilege parameters
        """
        findings = []
        
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        self.logger.info(f"👑 Privilege Escalation testi başlatılıyor: {url}")
        
        async with httpx.AsyncClient(timeout=self.timeout, verify=False,
                                     follow_redirects=True) as client:
            
            # Get baseline
            try:
                baseline_resp = await client.get(url, headers=headers, cookies=cookies)
                baseline_status = baseline_resp.status_code
                baseline_length = len(baseline_resp.text)
                
                # Test each privilege parameter
                for param_name in list(params.keys()) + self.auth_params:
                    if any(auth_param in param_name.lower() for auth_param in self.auth_params):
                        
                        # Determine escalation values
                        escalation_values = []
                        for key, values in self.priv_values.items():
                            if key in param_name.lower():
                                escalation_values.extend(values)
                        
                        if not escalation_values:
                            escalation_values = ['admin', '1', 'true']
                        
                        for priv_value in escalation_values:
                            # Build test URL
                            test_params = params.copy()
                            original_value = test_params.get(param_name, [''])[0]
                            test_params[param_name] = [priv_value]
                            
                            query_string = urlencode(test_params, doseq=True)
                            test_url = urlunparse((
                                parsed.scheme,
                                parsed.netloc,
                                parsed.path,
                                '',
                                query_string,
                                ''
                            ))
                            
                            test_resp = await client.get(test_url, headers=headers, cookies=cookies)
                            test_status = test_resp.status_code
                            test_length = len(test_resp.text)
                            
                            # Check for privilege escalation indicators
                            admin_indicators = [
                                'admin panel', 'administrator', 'dashboard',
                                'all users', 'user management', 'settings',
                                'delete user', 'manage', 'control panel'
                            ]
                            
                            test_text_lower = test_resp.text.lower()
                            indicators_found = sum(1 for indicator in admin_indicators 
                                                 if indicator in test_text_lower)
                            
                            # If response shows admin content
                            if test_status == 200 and (
                                indicators_found >= 2 or 
                                test_length > baseline_length * 1.2
                            ):
                                confidence = min(0.95, 0.6 + (indicators_found * 0.1))
                                
                                vuln = LogicVulnerability(
                                    vuln_type='priv_esc',
                                    url=url,
                                    parameter=param_name,
                                    original_value=original_value,
                                    tampered_value=priv_value,
                                    confidence=confidence,
                                    details=f"Privilege escalation via {param_name}={priv_value}",
                                    evidence={
                                        'baseline_length': baseline_length,
                                        'escalated_length': test_length,
                                        'admin_indicators_found': indicators_found,
                                        'indicators': [ind for ind in admin_indicators 
                                                     if ind in test_text_lower]
                                    }
                                )
                                
                                findings.append(vuln)
                                self.logger.warning(
                                    f"🚨 PRIVILEGE ESCALATION: {param_name}={priv_value} "
                                    f"({confidence*100:.1f}% confidence)"
                                )
                                
                                break  # Found escalation, no need to test more values
                            
                            await asyncio.sleep(0.3)
            
            except Exception as e:
                self.logger.error(f"Privilege escalation test error: {e}")
        
        return findings
    
    async def test_parameter_tampering(self, url: str, method: str = 'GET',
                                       headers: Optional[Dict] = None) -> List[LogicVulnerability]:
        """
        Test for parameter tampering vulnerabilities
        Focus on price, quantity, discount parameters
        """
        findings = []
        
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        # Parameters commonly tampered with
        tamperable_params = [
            'price', 'amount', 'cost', 'total',
            'quantity', 'qty', 'count',
            'discount', 'promo', 'coupon',
            'shipping', 'tax'
        ]
        
        self.logger.info(f"💰 Parameter Tampering testi başlatılıyor: {url}")
        
        async with httpx.AsyncClient(timeout=self.timeout, verify=False,
                                     follow_redirects=True) as client:
            
            for param_name in params:
                if any(tp in param_name.lower() for tp in tamperable_params):
                    original_value = params[param_name][0]
                    
                    try:
                        original_num = float(original_value)
                    except ValueError:
                        continue
                    
                    # Test tampering strategies
                    tampered_values = [
                        0,  # Zero
                        -1,  # Negative
                        0.01,  # Minimal
                        original_num * 0.1,  # 90% discount
                        9999999,  # Overflow
                    ]
                    
                    try:
                        # Get baseline
                        baseline_resp = await client.get(url, headers=headers)
                        baseline_status = baseline_resp.status_code
                        
                        for tampered_value in tampered_values:
                            test_params = params.copy()
                            test_params[param_name] = [str(tampered_value)]
                            
                            query_string = urlencode(test_params, doseq=True)
                            test_url = urlunparse((
                                parsed.scheme,
                                parsed.netloc,
                                parsed.path,
                                '',
                                query_string,
                                ''
                            ))
                            
                            test_resp = await client.get(test_url, headers=headers)
                            
                            # If tampered value is accepted (200 response)
                            if test_resp.status_code == 200:
                                vuln = LogicVulnerability(
                                    vuln_type='param_tampering',
                                    url=url,
                                    parameter=param_name,
                                    original_value=str(original_value),
                                    tampered_value=str(tampered_value),
                                    confidence=0.80,
                                    details=f"Parameter {param_name} accepts tampered value {tampered_value}",
                                    evidence={
                                        'status': test_resp.status_code,
                                        'original': original_value,
                                        'tampered': tampered_value
                                    }
                                )
                                
                                findings.append(vuln)
                                self.logger.warning(
                                    f"🚨 PARAMETER TAMPERING: {param_name}={original_value} → {tampered_value}"
                                )
                            
                            await asyncio.sleep(0.3)
                    
                    except Exception as e:
                        self.logger.error(f"Parameter tampering test error: {e}")
        
        return findings
    
    async def comprehensive_logic_test(self, url: str, method: str = 'GET',
                                      headers: Optional[Dict] = None,
                                      cookies: Optional[Dict] = None) -> Dict:
        """
        Run all logic tests comprehensively
        Returns combined results
        """
        self.logger.info(f"🚀 Comprehensive Logic Testing: {url}")
        
        all_findings = []
        
        # Run all tests concurrently
        results = await asyncio.gather(
            self.test_idor(url, method, headers, cookies),
            self.test_broken_auth(url, method, headers),
            self.test_privilege_escalation(url, method, headers, cookies),
            self.test_parameter_tampering(url, method, headers),
            return_exceptions=True
        )
        
        # Aggregate results
        for result in results:
            if isinstance(result, list):
                all_findings.extend(result)
            elif isinstance(result, Exception):
                self.logger.error(f"Test failed: {result}")
        
        # Generate report
        report = {
            'url': url,
            'total_vulnerabilities': len(all_findings),
            'findings': all_findings,
            'by_type': {
                'idor': len([f for f in all_findings if f.vuln_type == 'idor']),
                'broken_auth': len([f for f in all_findings if f.vuln_type == 'broken_auth']),
                'priv_esc': len([f for f in all_findings if f.vuln_type == 'priv_esc']),
                'param_tampering': len([f for f in all_findings if f.vuln_type == 'param_tampering']),
            },
            'critical_count': len([f for f in all_findings if f.confidence >= 0.9])
        }
        
        self.logger.info(
            f"✅ Logic test completed: {report['total_vulnerabilities']} vulnerabilities found"
        )
        
        return report


# Test code
async def main():
    """Test the Logic Tester"""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python logic_tester.py <target_url>")
        print("Example: python logic_tester.py 'https://example.com/profile?user_id=123'")
        sys.exit(1)
    
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
    )
    
    target = sys.argv[1]
    tester = LogicTester()
    
    print("\n" + "="*70)
    print("🔐 LOGIC VULNERABILITY TESTER")
    print("="*70)
    print(f"Target: {target}")
    print("="*70 + "\n")
    
    # Run comprehensive test
    report = await tester.comprehensive_logic_test(target)
    
    print("\n📊 TEST RESULTS:")
    print(f"Total Vulnerabilities: {report['total_vulnerabilities']}")
    print(f"Critical (≥90% confidence): {report['critical_count']}")
    print(f"\nBy Type:")
    for vuln_type, count in report['by_type'].items():
        if count > 0:
            print(f"  - {vuln_type}: {count}")
    
    if report['findings']:
        print("\n🚨 DETAILED FINDINGS:\n")
        for i, finding in enumerate(report['findings'], 1):
            print(f"[{i}] {finding.vuln_type.upper()}")
            print(f"    Parameter: {finding.parameter}")
            print(f"    Original: {finding.original_value}")
            print(f"    Tampered: {finding.tampered_value}")
            print(f"    Confidence: {finding.confidence*100:.1f}%")
            print(f"    Details: {finding.details}\n")


if __name__ == "__main__":
    asyncio.run(main())
