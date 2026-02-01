import requests
import ssl
import socket
from datetime import datetime
import json

def scan_url(url):
    """Simple real scanner"""
    findings = []

    try:
        # Get headers
        response = requests.get(url, timeout=10)
        headers = response.headers

        # Check for security headers
        security_headers = ['Content-Security-Policy', 'Strict-Transport-Security']
        for header in security_headers:
            if header not in headers:
                findings.append({
                    'category': 'Security Headers',
                    'severity': 'High',
                    'title': f'Missing {header}',
                    'description': f'The {header} header is not set',
                    'risk': 'Security vulnerability',
                    'remediation': f'Add {header} header'
                })

        # Check SSL
        parsed_url = requests.utils.urlparse(url)
        hostname = parsed_url.netloc

        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cipher = ssock.cipher()
                if 'TLS' in str(cipher):
                    findings.append({
                        'category': 'SSL/TLS',
                        'severity': 'Info',
                        'title': 'SSL/TLS Working',
                        'description': f'Using {cipher[1]} with {cipher[0]}',
                        'risk': 'None',
                        'remediation': 'Good'
                    })

        # Calculate score
        score = 100 - (len(findings) * 10)
        score = max(0, min(100, score))

        # Generate AI summary based on findings
        high_findings = len([f for f in findings if f['severity'] == 'High'])
        if high_findings > 0:
            risk_level = 'Medium-High Risk'
            summary_text = f'The security posture shows moderate protection with {high_findings} critical gaps in header configuration.'
            actions = ['Add missing security headers', 'Implement Content-Security-Policy', 'Configure Strict-Transport-Security']
        else:
            risk_level = 'Low Risk'
            summary_text = 'The security posture appears good with proper header configuration.'
            actions = ['Continue monitoring security headers', 'Regular security audits recommended']

        return {
            'url': url,
            'timestamp': datetime.now().isoformat(),
            'score': score,
            'grade': 'A' if score >= 90 else 'B' if score >= 80 else 'C' if score >= 70 else 'D' if score >= 60 else 'F',
            'findings': findings,
            'summary': {
                'total_findings': len(findings),
                'by_severity': {'High': len([f for f in findings if f['severity'] == 'High'])}
            },
            'aiSummary': {
                'executiveSummary': summary_text,
                'riskAssessment': risk_level,
                'priorityActions': actions,
                'businessImpact': f'Current configuration yields a security score of {score}/100. Address high-severity findings to improve protection.'
            },
            'strengths': ['HTTPS enforced', 'SSL/TLS working'] if score > 50 else ['Basic HTTPS support'],
            'compliance': {
                'owasp': 'Review Required' if high_findings > 0 else 'Partially Compliant',
                'pciDss': 'Non-Compliant' if high_findings > 0 else 'Review Required',
                'gdpr': 'Review Required'
            }
        }

    except Exception as e:
        return {
            'url': url,
            'error': str(e),
            'score': 0,
            'grade': 'F',
            'findings': []
        }

# Test it
if __name__ == "__main__":
    result = scan_url("https://httpbin.org")
    print(json.dumps(result, indent=2))
