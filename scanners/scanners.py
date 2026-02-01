"""
Security Scanners Module - Python Implementation
Expert-Level Passive Security Analysis

CRITICAL: All scanners are PASSIVE ONLY
- No exploitation
- No authentication bypass
- No brute force
- Detection and analysis only
"""

import ssl
import socket
import requests
import dns.resolver
import re
import hashlib
from urllib.parse import urlparse
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from enum import Enum
import OpenSSL
from bs4 import BeautifulSoup
import json


# ============================================================================
# Constants & Configuration
# ============================================================================

class Severity(Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


SEVERITY_SCORES = {
    Severity.CRITICAL: 20,
    Severity.HIGH: 10,
    Severity.MEDIUM: 5,
    Severity.LOW: 2,
    Severity.INFO: 0
}


@dataclass
class SecurityFinding:
    """Structured security finding"""
    category: str
    severity: Severity
    title: str
    description: str
    risk: str
    remediation: str
    cwe: Optional[str] = None
    cvss: Optional[float] = None
    source: str = "Security Scanner"
    evidence: Optional[Dict[str, Any]] = None


# ============================================================================
# SSL/TLS Scanner (PASSIVE)
# ============================================================================

class SSLScanner:
    """
    Passive SSL/TLS analysis
    - Certificate validation
    - Protocol versions
    - Cipher strength
    - No active attacks
    """
    
    def __init__(self, timeout: int = 10):
        self.timeout = timeout
    
    def scan(self, hostname: str, port: int = 443) -> List[SecurityFinding]:
        findings = []
        
        try:
            # Create SSL context
            context = ssl.create_default_context()
            
            # Get certificate
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    # Check TLS version
                    findings.extend(self._check_tls_version(version))
                    
                    # Check cipher strength
                    findings.extend(self._check_cipher(cipher))
                    
                    # Check certificate
                    findings.extend(self._check_certificate(cert, hostname))
                    
        except ssl.SSLError as e:
            findings.append(SecurityFinding(
                category="SSL/TLS",
                severity=Severity.HIGH,
                title="SSL/TLS Connection Failed",
                description=f"Failed to establish secure connection: {str(e)}",
                risk="Cannot verify secure communication",
                remediation="Ensure valid SSL/TLS configuration",
                source="SSL Scanner"
            ))
        except Exception as e:
            findings.append(SecurityFinding(
                category="SSL/TLS",
                severity=Severity.INFO,
                title="SSL/TLS Scan Error",
                description=f"Unable to complete SSL scan: {str(e)}",
                risk="N/A",
                remediation="N/A",
                source="SSL Scanner"
            ))
        
        return findings
    
    def _check_tls_version(self, version: str) -> List[SecurityFinding]:
        findings = []
        
        deprecated_versions = {
            'SSLv2': (Severity.CRITICAL, 'CWE-326'),
            'SSLv3': (Severity.CRITICAL, 'CWE-326'),
            'TLSv1': (Severity.HIGH, 'CWE-326'),
            'TLSv1.1': (Severity.MEDIUM, 'CWE-326')
        }
        
        if version in deprecated_versions:
            severity, cwe = deprecated_versions[version]
            findings.append(SecurityFinding(
                category="SSL/TLS",
                severity=severity,
                title=f"Deprecated TLS Version: {version}",
                description=f"Server supports deprecated {version} protocol",
                risk="Vulnerable to known protocol-level attacks (POODLE, BEAST, etc.)",
                remediation=f"Disable {version}. Enforce TLS 1.2 or higher",
                cwe=cwe,
                source="SSL Scanner"
            ))
        
        return findings
    
    def _check_cipher(self, cipher: tuple) -> List[SecurityFinding]:
        findings = []
        
        if cipher:
            cipher_name = cipher[0]
            
            # Check for weak ciphers
            weak_patterns = [
                'RC4', 'DES', 'MD5', 'NULL', 'EXPORT', 'anon'
            ]
            
            for pattern in weak_patterns:
                if pattern in cipher_name.upper():
                    findings.append(SecurityFinding(
                        category="SSL/TLS",
                        severity=Severity.HIGH,
                        title=f"Weak Cipher Suite Detected: {cipher_name}",
                        description=f"Server supports weak cipher: {cipher_name}",
                        risk="Encryption can be broken or bypassed",
                        remediation="Disable weak ciphers. Use strong AES-GCM suites",
                        cwe="CWE-327",
                        source="SSL Scanner"
                    ))
        
        return findings
    
    def _check_certificate(self, cert: Dict, hostname: str) -> List[SecurityFinding]:
        findings = []
        
        # Certificate expiration (warning)
        # In production, parse notAfter and check if expiring soon
        
        # Subject Alternative Name check
        san = cert.get('subjectAltName', [])
        if not san:
            findings.append(SecurityFinding(
                category="SSL/TLS",
                severity=Severity.LOW,
                title="Missing Subject Alternative Name",
                description="Certificate lacks SAN field",
                risk="Compatibility issues with modern browsers",
                remediation="Include SAN in certificate",
                source="SSL Scanner"
            ))
        
        return findings


# ============================================================================
# Security Headers Scanner (PASSIVE)
# ============================================================================

class SecurityHeadersScanner:
    """
    Analyzes HTTP security headers
    - Detection only, no exploitation
    - Checks for missing/misconfigured headers
    """
    
    REQUIRED_HEADERS = {
        'Content-Security-Policy': {
            'severity': Severity.HIGH,
            'risk': 'Cross-Site Scripting (XSS) attacks',
            'remediation': "Add CSP header: Content-Security-Policy: default-src 'self'",
            'cwe': 'CWE-79'
        },
        'Strict-Transport-Security': {
            'severity': Severity.HIGH,
            'risk': 'Man-in-the-Middle attacks, protocol downgrade',
            'remediation': 'Add HSTS header: Strict-Transport-Security: max-age=31536000; includeSubDomains',
            'cwe': 'CWE-319'
        },
        'X-Content-Type-Options': {
            'severity': Severity.MEDIUM,
            'risk': 'MIME-sniffing attacks',
            'remediation': 'Add header: X-Content-Type-Options: nosniff',
            'cwe': 'CWE-16'
        },
        'X-Frame-Options': {
            'severity': Severity.MEDIUM,
            'risk': 'Clickjacking attacks',
            'remediation': 'Add header: X-Frame-Options: DENY or SAMEORIGIN',
            'cwe': 'CWE-1021'
        },
        'Referrer-Policy': {
            'severity': Severity.LOW,
            'risk': 'Information leakage through referrer',
            'remediation': 'Add header: Referrer-Policy: strict-origin-when-cross-origin',
            'cwe': 'CWE-200'
        },
        'Permissions-Policy': {
            'severity': Severity.LOW,
            'risk': 'Unnecessary browser features enabled',
            'remediation': 'Add header: Permissions-Policy: geolocation=(), microphone=()',
            'cwe': 'CWE-16'
        }
    }
    
    def scan(self, url: str) -> List[SecurityFinding]:
        findings = []
        
        try:
            response = requests.get(url, timeout=10, allow_redirects=True)
            headers = response.headers
            
            # Check for missing security headers
            for header_name, header_info in self.REQUIRED_HEADERS.items():
                if header_name not in headers:
                    findings.append(SecurityFinding(
                        category="Security Headers",
                        severity=header_info['severity'],
                        title=f"Missing {header_name}",
                        description=f"The {header_name} header is not set",
                        risk=header_info['risk'],
                        remediation=header_info['remediation'],
                        cwe=header_info['cwe'],
                        source="Header Scanner"
                    ))
            
            # Check for information disclosure
            findings.extend(self._check_info_disclosure(headers))
            
        except requests.RequestException as e:
            findings.append(SecurityFinding(
                category="Security Headers",
                severity=Severity.INFO,
                title="Header Scan Error",
                description=f"Unable to retrieve headers: {str(e)}",
                risk="N/A",
                remediation="N/A",
                source="Header Scanner"
            ))
        
        return findings
    
    def _check_info_disclosure(self, headers: Dict) -> List[SecurityFinding]:
        findings = []
        
        # Check for server version disclosure
        if 'Server' in headers:
            server_value = headers['Server']
            # Check if version is exposed
            if re.search(r'\d+\.\d+', server_value):
                findings.append(SecurityFinding(
                    category="Configuration",
                    severity=Severity.MEDIUM,
                    title="Server Version Exposed",
                    description=f"Server header reveals version: {server_value}",
                    risk="Information disclosure aids targeted attacks",
                    remediation="Configure server to hide version information",
                    cwe="CWE-200",
                    source="Header Scanner"
                ))
        
        # Check for X-Powered-By
        if 'X-Powered-By' in headers:
            findings.append(SecurityFinding(
                category="Configuration",
                severity=Severity.LOW,
                title="Technology Stack Exposed",
                description=f"X-Powered-By header reveals: {headers['X-Powered-By']}",
                risk="Information disclosure about backend technology",
                remediation="Remove X-Powered-By header",
                cwe="CWE-200",
                source="Header Scanner"
            ))
        
        return findings


# ============================================================================
# Vulnerability Scanner (PASSIVE ONLY)
# ============================================================================

class VulnerabilityScanner:
    """
    PASSIVE vulnerability detection
    - CMS fingerprinting
    - Version detection
    - CVE lookup
    - NO EXPLOITATION
    """
    
    def __init__(self):
        self.cms_signatures = {
            'WordPress': {
                'patterns': ['/wp-content/', '/wp-includes/', 'wordpress'],
                'version_regex': r'wp-content/themes/.*?/.*?(\d+\.\d+\.\d+)',
                'common_files': ['/wp-login.php', '/readme.html']
            },
            'Drupal': {
                'patterns': ['/sites/all/', 'drupal.js', 'Drupal.settings'],
                'version_regex': r'Drupal (\d+\.\d+)',
                'common_files': ['/CHANGELOG.txt']
            },
            'Joomla': {
                'patterns': ['/components/com_', 'joomla!', '/administrator/'],
                'version_regex': r'Joomla! (\d+\.\d+\.\d+)',
                'common_files': ['/administrator/']
            }
        }
    
    def scan(self, url: str) -> List[SecurityFinding]:
        findings = []
        
        try:
            response = requests.get(url, timeout=10)
            content = response.text
            
            # CMS detection
            cms_detected = self._detect_cms(content, url)
            if cms_detected:
                findings.extend(self._check_cms_vulnerabilities(cms_detected))
            
            # Check for common admin paths (passive check)
            findings.extend(self._check_admin_exposure(url))
            
            # Check for directory listing
            findings.extend(self._check_directory_listing(content))
            
        except requests.RequestException:
            pass
        
        return findings
    
    def _detect_cms(self, content: str, url: str) -> Optional[Dict]:
        for cms_name, cms_info in self.cms_signatures.items():
            for pattern in cms_info['patterns']:
                if pattern in content.lower():
                    return {
                        'name': cms_name,
                        'info': cms_info
                    }
        return None
    
    def _check_cms_vulnerabilities(self, cms: Dict) -> List[SecurityFinding]:
        findings = []
        
        # Generic CMS warning (not exploiting)
        findings.append(SecurityFinding(
            category="CMS Detection",
            severity=Severity.INFO,
            title=f"{cms['name']} Detected",
            description=f"Content Management System identified: {cms['name']}",
            risk="Ensure CMS is updated to latest secure version",
            remediation=f"Check {cms['name']} security updates and apply patches",
            source="Vulnerability Scanner"
        ))
        
        return findings
    
    def _check_admin_exposure(self, url: str) -> List[SecurityFinding]:
        findings = []
        
        # Common admin paths (passive check, not brute force)
        admin_paths = ['/admin', '/administrator', '/wp-admin']
        
        for path in admin_paths:
            try:
                response = requests.head(f"{url.rstrip('/')}{path}", timeout=5)
                if response.status_code in [200, 301, 302]:
                    findings.append(SecurityFinding(
                        category="Configuration",
                        severity=Severity.LOW,
                        title="Admin Panel Accessible",
                        description=f"Admin interface found at public path: {path}",
                        risk="Increases attack surface for brute force attempts",
                        remediation="Consider IP whitelisting or moving admin to non-standard path",
                        cwe="CWE-425",
                        source="Vulnerability Scanner"
                    ))
            except:
                pass
        
        return findings
    
    def _check_directory_listing(self, content: str) -> List[SecurityFinding]:
        findings = []
        
        # Check for directory listing signatures
        listing_patterns = [
            'Index of /',
            'Directory listing for',
            'Parent Directory'
        ]
        
        if any(pattern in content for pattern in listing_patterns):
            findings.append(SecurityFinding(
                category="Configuration",
                severity=Severity.MEDIUM,
                title="Directory Listing Enabled",
                description="Server allows directory browsing",
                risk="Exposes file structure and potentially sensitive files",
                remediation="Disable directory listing in web server configuration",
                cwe="CWE-548",
                source="Vulnerability Scanner"
            ))
        
        return findings


# ============================================================================
# Malware Indicator Scanner (DETECTION ONLY)
# ============================================================================

class MalwareScanner:
    """
    Detects malware indicators - DOES NOT REMOVE
    - Obfuscated JavaScript
    - Suspicious redirects
    - Known malicious patterns
    """
    
    def scan(self, url: str) -> List[SecurityFinding]:
        findings = []
        
        try:
            response = requests.get(url, timeout=10)
            content = response.text
            
            # Parse HTML
            soup = BeautifulSoup(content, 'html.parser')
            
            # Check for obfuscated JavaScript
            findings.extend(self._check_obfuscated_js(soup))
            
            # Check for suspicious iframes
            findings.extend(self._check_suspicious_iframes(soup))
            
            # Check for redirect chains
            if len(response.history) > 3:
                findings.append(SecurityFinding(
                    category="Malware Indicators",
                    severity=Severity.MEDIUM,
                    title="Excessive Redirect Chain",
                    description=f"Page redirects {len(response.history)} times",
                    risk="Potential malicious redirect chain",
                    remediation="Review redirect logic and remove unnecessary redirects",
                    source="Malware Scanner"
                ))
            
        except requests.RequestException:
            pass
        
        return findings
    
    def _check_obfuscated_js(self, soup) -> List[SecurityFinding]:
        findings = []
        
        scripts = soup.find_all('script')
        for script in scripts:
            if script.string:
                code = script.string
                
                # Check for common obfuscation patterns
                obfuscation_indicators = [
                    len(re.findall(r'eval\(', code)) > 2,
                    len(re.findall(r'unescape\(', code)) > 2,
                    len(re.findall(r'fromCharCode', code)) > 5,
                    code.count('\\x') > 10
                ]
                
                if any(obfuscation_indicators):
                    findings.append(SecurityFinding(
                        category="Malware Indicators",
                        severity=Severity.HIGH,
                        title="Obfuscated JavaScript Detected",
                        description="Script contains obfuscation patterns commonly used in malware",
                        risk="Potential malicious code execution",
                        remediation="Review and deobfuscate scripts. Remove if malicious",
                        cwe="CWE-506",
                        source="Malware Scanner"
                    ))
                    break
        
        return findings
    
    def _check_suspicious_iframes(self, soup) -> List[SecurityFinding]:
        findings = []
        
        iframes = soup.find_all('iframe')
        for iframe in iframes:
            src = iframe.get('src', '')
            
            # Check for suspicious characteristics
            if any([
                'display:none' in str(iframe.get('style', '')),
                'width:0' in str(iframe.get('style', '')),
                'height:0' in str(iframe.get('style', ''))
            ]):
                findings.append(SecurityFinding(
                    category="Malware Indicators",
                    severity=Severity.HIGH,
                    title="Hidden iFrame Detected",
                    description=f"Hidden iframe found: {src[:100]}",
                    risk="Often used for malicious content injection",
                    remediation="Review iframe purpose and remove if malicious",
                    source="Malware Scanner"
                ))
        
        return findings


# ============================================================================
# Main Scanner Orchestrator
# ============================================================================

class SecurityScanOrchestrator:
    """
    Coordinates all security scanners
    Aggregates results
    """
    
    def __init__(self):
        self.ssl_scanner = SSLScanner()
        self.headers_scanner = SecurityHeadersScanner()
        self.vuln_scanner = VulnerabilityScanner()
        self.malware_scanner = MalwareScanner()
    
    def scan(self, url: str) -> Dict[str, Any]:
        parsed_url = urlparse(url)
        hostname = parsed_url.netloc
        
        all_findings = []
        
        # Run all scanners
        print(f"[*] Running SSL/TLS scan on {hostname}...")
        all_findings.extend(self.ssl_scanner.scan(hostname))
        
        print(f"[*] Running security headers scan...")
        all_findings.extend(self.headers_scanner.scan(url))
        
        print(f"[*] Running vulnerability scan...")
        all_findings.extend(self.vuln_scanner.scan(url))
        
        print(f"[*] Running malware indicator scan...")
        all_findings.extend(self.malware_scanner.scan(url))
        
        # Calculate score
        score = self._calculate_score(all_findings)
        
        return {
            'url': url,
            'findings': [self._finding_to_dict(f) for f in all_findings],
            'score': score,
            'grade': self._get_grade(score),
            'summary': self._generate_summary(all_findings)
        }
    
    def _finding_to_dict(self, finding: SecurityFinding) -> Dict:
        return {
            'category': finding.category,
            'severity': finding.severity.value,
            'title': finding.title,
            'description': finding.description,
            'risk': finding.risk,
            'remediation': finding.remediation,
            'cwe': finding.cwe,
            'source': finding.source
        }
    
    def _calculate_score(self, findings: List[SecurityFinding]) -> int:
        base_score = 100
        
        for finding in findings:
            base_score -= SEVERITY_SCORES[finding.severity]
        
        return max(0, min(100, base_score))
    
    def _get_grade(self, score: int) -> str:
        if score >= 90: return 'A'
        if score >= 80: return 'B'
        if score >= 70: return 'C'
        if score >= 60: return 'D'
        return 'F'
    
    def _generate_summary(self, findings: List[SecurityFinding]) -> Dict:
        severity_counts = {s: 0 for s in Severity}
        for finding in findings:
            severity_counts[finding.severity] += 1
        
        return {
            'total_findings': len(findings),
            'by_severity': {k.value: v for k, v in severity_counts.items()}
        }


# ============================================================================
# Example Usage
# ============================================================================

if __name__ == "__main__":
    scanner = SecurityScanOrchestrator()
    
    # Example scan
    result = scanner.scan("https://example.com")
    
    print("\n" + "="*80)
    print("SECURITY SCAN RESULTS")
    print("="*80)
    print(f"URL: {result['url']}")
    print(f"Score: {result['score']}/100 (Grade: {result['grade']})")
    print(f"\nFindings: {result['summary']['total_findings']}")
    print(json.dumps(result, indent=2))
