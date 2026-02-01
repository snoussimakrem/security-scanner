"use client";

import React, { useState, useEffect } from 'react';
import { AlertTriangle, Shield, Lock, CheckCircle, XCircle, AlertCircle, Download, Search, Clock, FileText, TrendingUp, Activity, Server, Key, Globe, Code } from 'lucide-react';

// AI-Powered Website Security Scanner
// Professional SaaS Implementation Following OWASP Guidelines

const SecurityScanner = () => {
  const [url, setUrl] = useState('');
  const [consent, setConsent] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [currentPhase, setCurrentPhase] = useState('');
  const [report, setReport] = useState<any>(null);
  const [scanHistory, setScanHistory] = useState([]);
  const [activeTab, setActiveTab] = useState('scan');

  // Simulated scanning phases
  const scanPhases = [
    { name: 'URL Validation', duration: 1000 },
    { name: 'SSL/TLS Analysis', duration: 1500 },
    { name: 'Security Headers', duration: 1200 },
    { name: 'Vulnerability Detection', duration: 2000 },
    { name: 'Malware Indicators', duration: 1800 },
    { name: 'AI Analysis', duration: 2500 }
  ];

  const performScan = async () => {
    if (!url || !consent) return;

    setScanning(true);
    setScanProgress(0);
    setReport(null);

    try {
      console.log('🔍 Starting real scan for:', url);

      // Call your Python scanner directly
      const response = await fetch('http://localhost:5000/scan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': '*'
        },
        mode: 'cors',
        body: JSON.stringify({ url })
      });

      console.log('📡 API Response status:', response.status);

      if (!response.ok) {
        throw new Error(`API returned ${response.status}: ${response.statusText}`);
      }

      const realResults = await response.json();
      console.log('✅ Real scan results:', realResults);

      // Simulate progress for better UX
      let totalProgress = 0;
      const progressStep = 100 / scanPhases.length;

      for (const phase of scanPhases) {
        setCurrentPhase(phase.name);
        await new Promise(resolve => setTimeout(resolve, phase.duration));
        totalProgress += progressStep;
        setScanProgress(Math.min(totalProgress, 100));
      }

      setReport(realResults);

      // Add to history
      setScanHistory(prev => [{
        url,
        timestamp: new Date().toISOString(),
        score: realResults.score,
        id: Date.now()
      }, ...prev.slice(0, 9)]);

      console.log('🎉 Scan completed successfully with real data!');

    } catch (error) {
      console.error('❌ Scan error:', error);
      alert('Scan failed: ' + error.message + '. Using demo data instead.');

      // Fallback to mock data if API fails
      const mockReport = await generateMockReport(url);
      setReport(mockReport);

      setScanHistory(prev => [{
        url,
        timestamp: new Date().toISOString(),
        score: mockReport.score,
        id: Date.now()
      }, ...prev.slice(0, 9)]);
    } finally {
      setScanning(false);
      setActiveTab('report');
    }
  };

  const generateMockReport = async (targetUrl: string) => {
    // Simulate AI analysis with Claude API
    const aiAnalysis = await simulateAIAnalysis(targetUrl);
    
    return {
      url: targetUrl,
      timestamp: new Date().toISOString(),
      score: 72,
      grade: 'B',
      issues: [
        {
          category: 'Security Headers',
          severity: 'High',
          title: 'Missing Content-Security-Policy',
          description: 'The Content-Security-Policy (CSP) header is not set, leaving the site vulnerable to XSS attacks.',
          risk: 'Cross-Site Scripting (XSS)',
          remediation: 'Add CSP header with strict policy: Content-Security-Policy: default-src \'self\'; script-src \'self\' \'unsafe-inline\'',
          cwe: 'CWE-79',
          source: 'Header Scanner'
        },
        {
          category: 'SSL/TLS',
          severity: 'Medium',
          title: 'TLS 1.1 Support Detected',
          description: 'Server supports deprecated TLS 1.1 protocol which has known vulnerabilities.',
          risk: 'Man-in-the-Middle attacks',
          remediation: 'Disable TLS 1.0 and 1.1, enforce TLS 1.2+ only',
          cwe: 'CWE-326',
          source: 'SSL Scanner'
        },
        {
          category: 'Configuration',
          severity: 'Medium',
          title: 'Server Version Exposed',
          description: 'Server header reveals nginx version information.',
          risk: 'Information disclosure aids targeted attacks',
          remediation: 'Configure server to hide version: server_tokens off;',
          cwe: 'CWE-200',
          source: 'Config Analyzer'
        },
        {
          category: 'Security Headers',
          severity: 'Low',
          title: 'Missing X-Content-Type-Options',
          description: 'X-Content-Type-Options header not set.',
          risk: 'MIME-sniffing attacks',
          remediation: 'Add header: X-Content-Type-Options: nosniff',
          cwe: 'CWE-16',
          source: 'Header Scanner'
        }
      ],
      strengths: [
        'HTTPS enforced with valid certificate',
        'HSTS header properly configured',
        'No known malware indicators detected',
        'Strong cipher suites enabled'
      ],
      aiSummary: aiAnalysis,
      compliance: {
        owasp: 'Partially Compliant',
        pciDss: 'Non-Compliant (TLS issue)',
        gdpr: 'Review Required'
      }
    };
  };

  const simulateAIAnalysis = async (url: string) => {
    // In production, this calls Claude API with defensive security prompt
    return {
      executiveSummary: 'The security posture shows moderate protection with critical gaps in header configuration. Primary concern is the missing Content-Security-Policy which leaves the application vulnerable to XSS attacks. Legacy TLS support should be addressed promptly.',
      riskAssessment: 'Medium-High Risk',
      priorityActions: [
        'Implement Content-Security-Policy header immediately',
        'Disable TLS 1.0 and 1.1 support',
        'Hide server version information'
      ],
      businessImpact: 'Current vulnerabilities could lead to data breaches, loss of customer trust, and potential compliance violations. Addressing these issues will significantly improve security posture.'
    };
  };

  const getSeverityColor = (severity: string) => {
    const colors: Record<string, string> = {
      Critical: 'from-red-500 to-red-600',
      High: 'from-orange-500 to-orange-600',
      Medium: 'from-yellow-500 to-yellow-600',
      Low: 'from-blue-500 to-blue-600'
    };
    return colors[severity] || 'from-gray-500 to-gray-600';
  };

  const getScoreColor = (score: number) => {
    if (score >= 90) return 'from-green-500 to-emerald-600';
    if (score >= 70) return 'from-blue-500 to-cyan-600';
    if (score >= 50) return 'from-yellow-500 to-orange-600';
    return 'from-red-500 to-rose-600';
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950">
      {/* Animated background grid */}
      <div className="fixed inset-0 bg-[linear-gradient(rgba(14,165,233,0.05)_1px,transparent_1px),linear-gradient(90deg,rgba(14,165,233,0.05)_1px,transparent_1px)] bg-[size:100px_100px] [mask-image:radial-gradient(ellipse_80%_50%_at_50%_50%,black,transparent)]"></div>
      
      {/* Header */}
      <header className="relative border-b border-slate-800/50 bg-slate-900/50 backdrop-blur-xl">
        <div className="container mx-auto px-6 py-6">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="relative">
                <Shield className="w-10 h-10 text-cyan-400" strokeWidth={1.5} />
                <div className="absolute inset-0 bg-cyan-400/20 blur-xl rounded-full"></div>
              </div>
              <div>
                <h1 className="text-2xl font-bold text-white tracking-tight">SecureAI Scanner</h1>
                <p className="text-sm text-slate-400">AI-Powered Security Analysis</p>
              </div>
            </div>
            <div className="flex items-center gap-4">
              <button className="px-4 py-2 text-slate-300 hover:text-white transition-colors flex items-center gap-2">
                <FileText className="w-4 h-4" />
                Documentation
              </button>
              <button className="px-6 py-2 bg-gradient-to-r from-cyan-500 to-blue-500 rounded-lg text-white font-medium hover:shadow-lg hover:shadow-cyan-500/25 transition-all">
                Sign In
              </button>
            </div>
          </div>
        </div>
      </header>

      {/* Navigation Tabs */}
      <div className="relative border-b border-slate-800/50 bg-slate-900/30 backdrop-blur-sm">
        <div className="container mx-auto px-6">
          <div className="flex gap-8">
            {[
              { id: 'scan', label: 'New Scan', icon: Search },
              { id: 'report', label: 'Report', icon: FileText, disabled: !report },
              { id: 'history', label: 'History', icon: Clock }
            ].map(tab => (
              <button
                key={tab.id}
                onClick={() => !tab.disabled && setActiveTab(tab.id)}
                disabled={tab.disabled}
                className={`flex items-center gap-2 px-4 py-4 border-b-2 transition-all ${
                  activeTab === tab.id
                    ? 'border-cyan-400 text-white'
                    : tab.disabled
                    ? 'border-transparent text-slate-600 cursor-not-allowed'
                    : 'border-transparent text-slate-400 hover:text-white'
                }`}
              >
                <tab.icon className="w-4 h-4" />
                {tab.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <main className="relative container mx-auto px-6 py-12">
        {/* Scan Tab */}
        {activeTab === 'scan' && (
          <div className="max-w-4xl mx-auto">
            <div className="text-center mb-12">
              <h2 className="text-5xl font-bold text-white mb-4 bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent">
                Professional Security Analysis
              </h2>
              <p className="text-xl text-slate-400">
                Comprehensive vulnerability scanning powered by AI
              </p>
            </div>

            {/* Scan Form */}
            <div className="bg-gradient-to-br from-slate-800/50 to-slate-900/50 rounded-2xl p-8 border border-slate-700/50 backdrop-blur-sm shadow-2xl">
              <div className="mb-6">
                <label className="block text-sm font-medium text-slate-300 mb-2">
                  Website URL
                </label>
                <div className="relative">
                  <Globe className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-slate-500" />
                  <input
                    type="url"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    placeholder="https://example.com"
                    className="w-full pl-12 pr-4 py-4 bg-slate-900/50 border border-slate-700 rounded-xl text-white placeholder-slate-500 focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/20 transition-all outline-none"
                    disabled={scanning}
                  />
                </div>
              </div>

              {/* Legal Consent - CRITICAL */}
              <div className="mb-8 p-6 bg-amber-500/10 border border-amber-500/30 rounded-xl">
                <div className="flex items-start gap-3">
                  <input
                    type="checkbox"
                    id="consent"
                    checked={consent}
                    onChange={(e) => setConsent(e.target.checked)}
                    disabled={scanning}
                    className="mt-1 w-5 h-5 rounded border-amber-500 text-amber-500 focus:ring-amber-500"
                  />
                  <label htmlFor="consent" className="text-sm text-slate-300 cursor-pointer">
                    <span className="font-semibold text-amber-400">Legal Authorization Required:</span> I confirm that I own this website or have explicit written authorization from the owner to perform this security scan. Unauthorized scanning may violate computer fraud laws (CFAA, GDPR Article 32). By proceeding, I accept full legal responsibility.
                  </label>
                </div>
              </div>

              <button
                onClick={performScan}
                disabled={!url || !consent || scanning}
                className="w-full py-4 bg-gradient-to-r from-cyan-500 to-blue-500 rounded-xl text-white font-semibold text-lg disabled:opacity-50 disabled:cursor-not-allowed hover:shadow-lg hover:shadow-cyan-500/50 transition-all flex items-center justify-center gap-3"
              >
                {scanning ? (
                  <>
                    <Activity className="w-5 h-5 animate-pulse" />
                    Scanning... {Math.round(scanProgress)}%
                  </>
                ) : (
                  <>
                    <Shield className="w-5 h-5" />
                    Start Security Scan
                  </>
                )}
              </button>

              {/* Scanning Progress */}
              {scanning && (
                <div className="mt-8 space-y-4">
                  <div className="relative h-2 bg-slate-900 rounded-full overflow-hidden">
                    <div
                      className="absolute inset-y-0 left-0 bg-gradient-to-r from-cyan-500 to-blue-500 transition-all duration-500"
                      style={{ width: `${scanProgress}%` }}
                    ></div>
                  </div>
                  <div className="flex items-center justify-center gap-2 text-slate-400">
                    <Activity className="w-4 h-4 animate-pulse" />
                    <span className="text-sm">{currentPhase}</span>
                  </div>
                </div>
              )}

              {/* What We Scan */}
              <div className="mt-8 pt-8 border-t border-slate-700">
                <h3 className="text-lg font-semibold text-white mb-4">Comprehensive Analysis Includes:</h3>
                <div className="grid grid-cols-2 gap-4">
                  {[
                    { icon: Lock, label: 'SSL/TLS Configuration' },
                    { icon: Shield, label: 'Security Headers' },
                    { icon: AlertTriangle, label: 'Vulnerability Detection' },
                    { icon: Code, label: 'Malware Indicators' },
                    { icon: Server, label: 'Configuration Analysis' },
                    { icon: Key, label: 'AI Risk Assessment' }
                  ].map((item, i) => (
                    <div key={i} className="flex items-center gap-3 text-slate-300">
                      <item.icon className="w-5 h-5 text-cyan-400" />
                      <span className="text-sm">{item.label}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Disclaimer */}
            <div className="mt-8 p-6 bg-slate-800/30 border border-slate-700/50 rounded-xl">
              <div className="flex gap-3">
                <AlertCircle className="w-5 h-5 text-slate-400 flex-shrink-0 mt-0.5" />
                <div className="text-sm text-slate-400">
                  <p className="font-medium text-slate-300 mb-2">Responsible Use Policy</p>
                  <p>This tool performs <strong>passive security analysis</strong> only. We DO NOT perform exploitation, brute force attacks, DoS testing, or authentication bypass. All scans are logged with timestamp and IP address. Misuse will result in account termination and potential legal action.</p>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Report Tab */}
        {activeTab === 'report' && report && (
          <div className="max-w-6xl mx-auto space-y-6">
            {/* Score Card */}
            <div className="bg-gradient-to-br from-slate-800/50 to-slate-900/50 rounded-2xl p-8 border border-slate-700/50 backdrop-blur-sm">
              <div className="flex items-center justify-between mb-6">
                <div>
                  <h2 className="text-3xl font-bold text-white mb-2">Security Report</h2>
                  <p className="text-slate-400">{report.url}</p>
                  <p className="text-sm text-slate-500">{new Date(report.timestamp).toLocaleString()}</p>
                </div>
                <button className="flex items-center gap-2 px-6 py-3 bg-slate-700 hover:bg-slate-600 rounded-xl text-white transition-colors">
                  <Download className="w-4 h-4" />
                  Export PDF
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                {/* Score */}
                <div className="col-span-1 bg-slate-900/50 rounded-xl p-6 border border-slate-700/50">
                  <div className="text-center">
                    <div className={`w-32 h-32 mx-auto rounded-full bg-gradient-to-br ${getScoreColor(report.score)} flex items-center justify-center mb-4 shadow-lg`}>
                      <div className="text-5xl font-bold text-white">{report.score}</div>
                    </div>
                    <div className="text-2xl font-bold text-white mb-1">Grade B</div>
                    <div className="text-slate-400">Security Score</div>
                  </div>
                </div>

                {/* AI Summary */}
                <div className="col-span-2 bg-slate-900/50 rounded-xl p-6 border border-slate-700/50">
                  <div className="flex items-center gap-2 mb-4">
                    <TrendingUp className="w-5 h-5 text-cyan-400" />
                    <h3 className="font-semibold text-white">AI Executive Summary</h3>
                  </div>
                  <p className="text-slate-300 mb-4">{report.aiSummary?.executiveSummary || 'Analysis in progress...'}</p>
                  <div className="flex items-center gap-2">
                    <span className="px-3 py-1 bg-orange-500/20 text-orange-400 rounded-full text-sm font-medium">
                      {report.aiSummary?.riskAssessment || 'Analyzing...'}
                    </span>
                  </div>
                </div>
              </div>
            </div>

            {/* Priority Actions */}
            <div className="bg-gradient-to-br from-slate-800/50 to-slate-900/50 rounded-2xl p-8 border border-slate-700/50">
              <h3 className="text-xl font-bold text-white mb-4">Priority Actions</h3>
              <div className="space-y-3">
                {(report.aiSummary?.priorityActions || []).map((action, i) => (
                  <div key={i} className="flex items-start gap-3 p-4 bg-slate-900/50 rounded-xl border border-slate-700/50">
                    <div className="w-6 h-6 rounded-full bg-cyan-500 text-white flex items-center justify-center text-sm font-bold flex-shrink-0">
                      {i + 1}
                    </div>
                    <p className="text-slate-300">{action}</p>
                  </div>
                ))}
              </div>
            </div>

            {/* Issues */}
            <div className="bg-gradient-to-br from-slate-800/50 to-slate-900/50 rounded-2xl p-8 border border-slate-700/50">
              <h3 className="text-xl font-bold text-white mb-6">Detected Issues ({report.findings ? report.findings.length : report.issues ? report.issues.length : 0})</h3>
              <div className="space-y-4">
                {(report.findings || report.issues || []).map((issue, i) => (
                  <div key={i} className="bg-slate-900/50 rounded-xl border border-slate-700/50 overflow-hidden">
                    <div className="p-6">
                      <div className="flex items-start justify-between mb-4">
                        <div className="flex items-center gap-3">
                          <div className={`px-3 py-1 bg-gradient-to-r ${getSeverityColor(issue.severity)} rounded-full text-white text-sm font-medium`}>
                            {issue.severity}
                          </div>
                          <h4 className="font-semibold text-white">{issue.title}</h4>
                        </div>
                        <span className="text-xs text-slate-500 bg-slate-800 px-2 py-1 rounded">{issue.cwe || 'N/A'}</span>
                      </div>

                      <div className="space-y-4">
                        <div>
                          <p className="text-sm text-slate-400 mb-1">Description:</p>
                          <p className="text-slate-300">{issue.description}</p>
                        </div>

                        <div>
                          <p className="text-sm text-slate-400 mb-1">Risk:</p>
                          <p className="text-slate-300">{issue.risk}</p>
                        </div>

                        <div className="bg-slate-800/50 rounded-lg p-4 border-l-4 border-cyan-500">
                          <p className="text-sm text-slate-400 mb-2">💡 Remediation:</p>
                          <code className="text-sm text-cyan-300 font-mono">{issue.remediation}</code>
                        </div>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Strengths */}
            <div className="bg-gradient-to-br from-slate-800/50 to-slate-900/50 rounded-2xl p-8 border border-slate-700/50">
              <h3 className="text-xl font-bold text-white mb-4">Security Strengths</h3>
              <div className="grid grid-cols-2 gap-4">
                {(report.strengths || []).map((strength, i) => (
                  <div key={i} className="flex items-center gap-3 p-4 bg-slate-900/50 rounded-xl border border-slate-700/50">
                    <CheckCircle className="w-5 h-5 text-green-400 flex-shrink-0" />
                    <span className="text-slate-300">{strength}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Compliance */}
            <div className="bg-gradient-to-br from-slate-800/50 to-slate-900/50 rounded-2xl p-8 border border-slate-700/50">
              <h3 className="text-xl font-bold text-white mb-4">Compliance Status</h3>
              <div className="grid grid-cols-3 gap-4">
                {Object.entries(report.compliance || {}).map(([framework, status]) => (
                  <div key={framework} className="p-4 bg-slate-900/50 rounded-xl border border-slate-700/50">
                    <div className="text-sm text-slate-400 mb-1">{framework.toUpperCase()}</div>
                    <div className="font-semibold text-white">{status as string}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* History Tab */}
        {activeTab === 'history' && (
          <div className="max-w-4xl mx-auto">
            <h2 className="text-3xl font-bold text-white mb-6">Scan History</h2>
            {scanHistory.length === 0 ? (
              <div className="text-center py-12 bg-slate-800/30 rounded-2xl border border-slate-700/50">
                <Clock className="w-16 h-16 text-slate-600 mx-auto mb-4" />
                <p className="text-slate-400">No scans yet. Start your first security scan.</p>
              </div>
            ) : (
              <div className="space-y-4">
                {scanHistory.map((scan) => (
                  <div key={scan.id} className="bg-gradient-to-br from-slate-800/50 to-slate-900/50 rounded-xl p-6 border border-slate-700/50 hover:border-cyan-500/50 transition-colors cursor-pointer">
                    <div className="flex items-center justify-between">
                      <div className="flex-1">
                        <div className="font-semibold text-white mb-1">{scan.url}</div>
                        <div className="text-sm text-slate-400">{new Date(scan.timestamp).toLocaleString()}</div>
                      </div>
                      <div className="flex items-center gap-4">
                        <div className={`w-16 h-16 rounded-xl bg-gradient-to-br ${getScoreColor(scan.score)} flex items-center justify-center`}>
                          <div className="text-2xl font-bold text-white">{scan.score}</div>
                        </div>
                        <button className="px-4 py-2 bg-slate-700 hover:bg-slate-600 rounded-lg text-white transition-colors">
                          View Report
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </main>

      {/* Footer */}
      <footer className="relative border-t border-slate-800/50 bg-slate-900/50 backdrop-blur-xl mt-20">
        <div className="container mx-auto px-6 py-8">
          <div className="grid grid-cols-4 gap-8 mb-8">
            <div>
              <h4 className="font-semibold text-white mb-4">Product</h4>
              <ul className="space-y-2 text-sm text-slate-400">
                <li><a href="#" className="hover:text-white transition-colors">Features</a></li>
                <li><a href="#" className="hover:text-white transition-colors">Pricing</a></li>
                <li><a href="#" className="hover:text-white transition-colors">API</a></li>
              </ul>
            </div>
            <div>
              <h4 className="font-semibold text-white mb-4">Legal</h4>
              <ul className="space-y-2 text-sm text-slate-400">
                <li><a href="#" className="hover:text-white transition-colors">Terms of Service</a></li>
                <li><a href="#" className="hover:text-white transition-colors">Privacy Policy</a></li>
                <li><a href="#" className="hover:text-white transition-colors">Responsible Use</a></li>
              </ul>
            </div>
            <div>
              <h4 className="font-semibold text-white mb-4">Resources</h4>
              <ul className="space-y-2 text-sm text-slate-400">
                <li><a href="#" className="hover:text-white transition-colors">Documentation</a></li>
                <li><a href="#" className="hover:text-white transition-colors">Security Best Practices</a></li>
                <li><a href="#" className="hover:text-white transition-colors">OWASP Guidelines</a></li>
              </ul>
            </div>
            <div>
              <h4 className="font-semibold text-white mb-4">Contact</h4>
              <ul className="space-y-2 text-sm text-slate-400">
                <li><a href="#" className="hover:text-white transition-colors">Support</a></li>
                <li><a href="#" className="hover:text-white transition-colors">Security Disclosure</a></li>
                <li><a href="mailto:security@example.com" className="hover:text-white transition-colors">security@example.com</a></li>
              </ul>
            </div>
          </div>
          <div className="pt-8 border-t border-slate-800 text-center text-sm text-slate-500">
            <p>© 2026 SecureAI Scanner. All rights reserved. Built with defensive security principles following OWASP Top 10.</p>
          </div>
        </div>
      </footer>
    </div>
  );
};

export default SecurityScanner;