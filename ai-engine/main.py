"""
AI Engine Main File - Google Gemini Version
"""

from ai_analyzer import AISecurityAnalyzer, ComplianceMapper, ReportGenerator
import os

print("=" * 60)
print("AI Security Analyzer - Google Gemini Version")
print("=" * 60)

# Check API key
api_key = os.environ.get("GEMINI_API_KEY")
if api_key:
    print(f"✓ Gemini API Key found: {api_key[:10]}...")
else:
    print("⚠  GEMINI_API_KEY not found in environment")
    print("⚠  AI analysis will use fallback mode")

# Test initialization
try:
    analyzer = AISecurityAnalyzer()
    print("✓ AI Analyzer initialized successfully!")
    
    # Test with sample data
    sample_data = {
        'url': 'https://example.com',
        'score': 85,
        'grade': 'B',
        'findings': [],
        'summary': {'total_findings': 0, 'by_severity': {}}
    }
    
    print("✓ Ready to process security scan results")
    print("✓ This service runs in background for scanner workers")
    
except Exception as e:
    print(f"✗ Error initializing AI Analyzer: {e}")
    print("✗ Check your GEMINI_API_KEY in .env file")

print("=" * 60)