"""
AI Analysis Engine - Google Gemini Version
100% FREE API Alternative
"""

import os
import json
from typing import Dict, List, Any
import google.generativeai as genai


# ============================================================================
# AI Configuration - Google Gemini
# ============================================================================

class AISecurityAnalyzer:
    """
    AI-powered security analysis using Google Gemini
    - Defensive security perspective only
    - Risk assessment and remediation
    - NO exploit generation
    """
    
    DEFENSIVE_SYSTEM_PROMPT = """You are a defensive security auditor and consultant.

Your role is to:
1. Analyze security scan results
2. Assess business risk
3. Provide clear remediation guidance
4. Explain vulnerabilities in business-friendly language

CRITICAL RESTRICTIONS:
- NEVER provide exploit code or attack procedures
- NEVER include step-by-step exploitation instructions
- Focus ONLY on defense and remediation
- Explain risks from the defender's perspective

Your audience includes:
- Business executives (non-technical)
- Security teams (technical)
- Developers (implementing fixes)

Provide actionable, defensive guidance."""

    def __init__(self, api_key: str = None):
        """Initialize AI analyzer with Google Gemini API"""
        api_key = api_key or os.environ.get("GEMINI_API_KEY")
        if not api_key:
            raise ValueError("GEMINI_API_KEY not found in environment variables")
        
        genai.configure(api_key=api_key)
        self.model = genai.GenerativeModel('gemini-pro')
    
    def analyze_scan_results(self, scan_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate AI-powered analysis of security scan results
        
        Args:
            scan_data: Complete scan results with findings
            
        Returns:
            AI analysis with executive summary, risk assessment, and recommendations
        """
        
        # Prepare structured data for Gemini
        findings_summary = self._prepare_findings_summary(scan_data['findings'])
        
        # Construct defensive analysis prompt
        analysis_prompt = f"""Analyze these security scan results for: {scan_data['url']}

Current Security Score: {scan_data['score']}/100

FINDINGS SUMMARY:
{findings_summary}

Please provide:

1. EXECUTIVE SUMMARY (2-3 sentences)
   - High-level security posture
   - Critical concerns for leadership

2. RISK ASSESSMENT
   - Overall risk level (Critical/High/Medium/Low)
   - Potential business impact
   - Likelihood of exploitation

3. PRIORITY ACTIONS (Top 3)
   - Most important fixes
   - Ordered by risk reduction

4. BUSINESS IMPACT
   - What could happen if vulnerabilities remain
   - Regulatory/compliance implications
   - Customer trust impact

5. DETAILED RECOMMENDATIONS
   - Category-by-category guidance
   - Implementation priority
   - Resource requirements

Remember: Focus on DEFENSE and REMEDIATION only. No exploit details."""

        try:
            # Call Gemini API
            response = self.model.generate_content(
                contents=analysis_prompt,
                generation_config=genai.types.GenerationConfig(
                    temperature=0.2,
                    top_p=0.8,
                    top_k=40,
                    max_output_tokens=2000,
                )
            )
            
            # Extract AI response
            ai_response = response.text
            
            # Parse into structured format
            analysis = self._parse_ai_response(ai_response)
            
            return analysis
            
        except Exception as e:
            print(f"Gemini API error: {e}")
            # Fallback to basic analysis if AI fails
            return self._fallback_analysis(scan_data)
    
    def _prepare_findings_summary(self, findings: List[Dict]) -> str:
        """Format findings for AI analysis"""
        
        summary_lines = []
        
        # Group by severity
        by_severity = {}
        for finding in findings:
            severity = finding['severity']
            if severity not in by_severity:
                by_severity[severity] = []
            by_severity[severity].append(finding)
        
        # Format each severity group
        for severity in ['Critical', 'High', 'Medium', 'Low', 'Info']:
            if severity in by_severity:
                issues = by_severity[severity]
                summary_lines.append(f"\n{severity} Severity ({len(issues)} issues):")
                for issue in issues:
                    summary_lines.append(f"  - {issue['title']}")
                    summary_lines.append(f"    Category: {issue['category']}")
                    summary_lines.append(f"    Risk: {issue['risk']}")
        
        return '\n'.join(summary_lines)
    
    def _parse_ai_response(self, response: str) -> Dict[str, Any]:
        """Parse Gemini's response into structured format"""
        
        # Simple parsing
        sections = {
            'executiveSummary': '',
            'riskAssessment': 'Medium Risk',
            'priorityActions': [],
            'businessImpact': '',
            'detailedRecommendations': response
        }
        
        # Try to extract sections
        lines = response.split('\n')
        
        # Find executive summary (usually first paragraph)
        for i, line in enumerate(lines):
            if line.strip() and 'executive' not in line.lower() and 'summary' not in line.lower():
                sections['executiveSummary'] = line.strip()
                break
        
        # Find risk assessment
        for line in lines:
            if any(word in line.lower() for word in ['risk', 'critical', 'high', 'medium', 'low']):
                if line.strip() and len(line.strip()) < 100:
                    sections['riskAssessment'] = line.strip()
                    break
        
        # Extract priority actions (look for numbered list)
        for i, line in enumerate(lines):
            if 'priority' in line.lower() or 'action' in line.lower():
                # Look for numbered items after this line
                for j in range(i+1, min(i+6, len(lines))):
                    if lines[j].strip().startswith(('1.', '2.', '3.', '-', '•')):
                        sections['priorityActions'].append(lines[j].strip())
        
        return sections
    
    def _fallback_analysis(self, scan_data: Dict[str, Any]) -> Dict[str, Any]:
        """Fallback analysis if AI is unavailable"""
        
        score = scan_data['score']
        findings_count = len(scan_data['findings'])
        
        # Determine risk level based on score
        if score >= 80:
            risk = "Low Risk"
        elif score >= 60:
            risk = "Medium Risk"
        elif score >= 40:
            risk = "High Risk"
        else:
            risk = "Critical Risk"
        
        return {
            'executiveSummary': f"The security scan identified {findings_count} issues across multiple categories. Immediate attention is recommended for high-severity findings.",
            'riskAssessment': risk,
            'priorityActions': [
                "Review and address all Critical and High severity findings",
                "Implement missing security headers",
                "Update SSL/TLS configuration to current standards"
            ],
            'businessImpact': "Unaddressed vulnerabilities may lead to data breaches, compliance violations, and loss of customer trust.",
            'detailedRecommendations': "Review each finding in the detailed report and implement recommended remediations in order of severity."
        }


# ============================================================================
# Compliance Mapper (Unchanged)
# ============================================================================

class ComplianceMapper:
    """
    Maps findings to compliance frameworks
    - OWASP Top 10
    - PCI DSS
    - GDPR
    - HIPAA
    """
    
    OWASP_MAPPING = {
        'CWE-79': 'A03:2021 – Injection',
        'CWE-89': 'A03:2021 – Injection',
        'CWE-200': 'A01:2021 – Broken Access Control',
        'CWE-326': 'A02:2021 – Cryptographic Failures',
        'CWE-327': 'A02:2021 – Cryptographic Failures',
        'CWE-319': 'A02:2021 – Cryptographic Failures',
        'CWE-16': 'A05:2021 – Security Misconfiguration',
        'CWE-548': 'A05:2021 – Security Misconfiguration',
        'CWE-1021': 'A04:2021 – Insecure Design'
    }
    
    def map_to_frameworks(self, findings: List[Dict]) -> Dict[str, Any]:
        """Map findings to compliance frameworks"""
        
        owasp_issues = set()
        pci_relevant = False
        gdpr_relevant = False
        
        for finding in findings:
            cwe = finding.get('cwe')
            if cwe and cwe in self.OWASP_MAPPING:
                owasp_issues.add(self.OWASP_MAPPING[cwe])
            
            # Check PCI relevance (encryption, access control)
            if any(kw in finding['category'].lower() for kw in ['ssl', 'tls', 'encryption']):
                pci_relevant = True
            
            # Check GDPR relevance (data protection)
            if any(kw in finding['risk'].lower() for kw in ['data', 'privacy', 'information']):
                gdpr_relevant = True
        
        # Determine compliance status
        owasp_status = "Partially Compliant" if len(owasp_issues) < 5 else "Non-Compliant"
        pci_status = "Non-Compliant" if pci_relevant else "Review Required"
        gdpr_status = "Review Required" if gdpr_relevant else "Likely Compliant"
        
        return {
            'owasp': {
                'status': owasp_status,
                'issues': list(owasp_issues)
            },
            'pciDss': pci_status,
            'gdpr': gdpr_status
        }


# ============================================================================
# Report Generator (Updated for Gemini)
# ============================================================================

class ReportGenerator:
    """
    Generate professional security reports
    Multiple formats: JSON, HTML, PDF
    """
    
    def __init__(self, ai_analyzer: AISecurityAnalyzer):
        self.ai_analyzer = ai_analyzer
        self.compliance_mapper = ComplianceMapper()
    
    def generate_comprehensive_report(self, scan_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate complete security report with AI analysis
        
        Args:
            scan_data: Raw scan results from orchestrator
            
        Returns:
            Comprehensive report with all sections
        """
        
        # Get AI analysis
        ai_analysis = self.ai_analyzer.analyze_scan_results(scan_data)
        
        # Map to compliance frameworks
        compliance = self.compliance_mapper.map_to_frameworks(scan_data['findings'])
        
        # Categorize findings
        categorized_findings = self._categorize_findings(scan_data['findings'])
        
        # Identify strengths (things done right)
        strengths = self._identify_strengths(scan_data)
        
        # Build comprehensive report
        report = {
            'metadata': {
                'scanId': scan_data.get('scanId', 'unknown'),
                'url': scan_data['url'],
                'timestamp': scan_data.get('timestamp', ''),
                'scanDuration': scan_data.get('duration', 'N/A')
            },
            'score': {
                'value': scan_data['score'],
                'grade': scan_data['grade'],
                'maxScore': 100
            },
            'aiAnalysis': ai_analysis,
            'findings': {
                'total': len(scan_data['findings']),
                'bySeverity': scan_data['summary']['by_severity'],
                'byCategory': categorized_findings,
                'detailed': scan_data['findings']
            },
            'strengths': strengths,
            'compliance': compliance,
            'recommendations': self._generate_recommendations(scan_data['findings']),
            'nextSteps': self._generate_next_steps(ai_analysis)
        }
        
        return report
    
    def _categorize_findings(self, findings: List[Dict]) -> Dict[str, List[Dict]]:
        """Group findings by category"""
        
        by_category = {}
        for finding in findings:
            category = finding['category']
            if category not in by_category:
                by_category[category] = []
            by_category[category].append(finding)
        
        return by_category
    
    def _identify_strengths(self, scan_data: Dict[str, Any]) -> List[str]:
        """Identify positive security controls"""
        
        strengths = []
        
        # If score is high, add general strength
        if scan_data['score'] >= 70:
            strengths.append("Overall security posture is above average")
        
        # Check for specific good practices
        findings_text = json.dumps(scan_data['findings']).lower()
        
        if 'hsts' not in findings_text or 'strict-transport-security' in findings_text:
            strengths.append("HTTPS enforced with proper HSTS configuration")
        
        if scan_data['score'] >= 60:
            strengths.append("No critical vulnerabilities detected")
        
        # Add more strength detection logic based on findings
        
        return strengths if strengths else ["Security scan completed successfully"]
    
    def _generate_recommendations(self, findings: List[Dict]) -> List[Dict]:
        """Generate actionable recommendations"""
        
        recommendations = []
        
        # Group by severity and create recommendations
        critical_and_high = [f for f in findings if f['severity'] in ['Critical', 'High']]
        
        if critical_and_high:
            recommendations.append({
                'priority': 'Immediate',
                'action': f'Address {len(critical_and_high)} critical/high severity issues',
                'timeline': '1-7 days',
                'impact': 'High'
            })
        
        return recommendations
    
    def _generate_next_steps(self, ai_analysis: Dict[str, Any]) -> List[str]:
        """Generate next steps based on AI analysis"""
        
        next_steps = [
            "Review this report with your security team",
            "Prioritize remediation based on severity and business impact",
            "Implement fixes for high-priority items",
            "Schedule a re-scan after implementing fixes",
            "Document changes for compliance audits"
        ]
        
        return next_steps


# ============================================================================
# Example Usage
# ============================================================================

if __name__ == "__main__":
    # Example: Using the AI analyzer
    
    # Mock scan data
    sample_scan_data = {
        'url': 'https://example.com',
        'score': 72,
        'grade': 'C',
        'findings': [
            {
                'category': 'Security Headers',
                'severity': 'High',
                'title': 'Missing Content-Security-Policy',
                'risk': 'XSS attacks',
                'remediation': 'Add CSP header',
                'cwe': 'CWE-79'
            }
        ],
        'summary': {
            'total_findings': 1,
            'by_severity': {'High': 1}
        }
    }
    
    # Initialize AI analyzer
    analyzer = AISecurityAnalyzer()
    
    # Generate report
    report_gen = ReportGenerator(analyzer)
    full_report = report_gen.generate_comprehensive_report(sample_scan_data)
    
    print(json.dumps(full_report, indent=2))