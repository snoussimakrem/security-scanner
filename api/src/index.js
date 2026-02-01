// Backend API Implementation - Node.js with Fastify
// Expert-Level Security Scanner with Legal Safeguards

import Fastify from 'fastify';
import { z } from 'zod';
import Redis from 'ioredis';
import { Pool } from 'pg';
import crypto from 'crypto';

// ============================================================================
// PHASE 0: Legal & Security Framework
// ============================================================================

const LEGAL_DISCLAIMER = {
  allowedActions: [
    'Passive scanning',
    'Public surface analysis',
    'Configuration detection',
    'Vulnerability identification',
    'AI-powered risk assessment'
  ],
  forbiddenActions: [
    'Active exploitation',
    'Brute force attacks',
    'Authentication bypass',
    'DoS or stress testing',
    'Unauthorized access attempts'
  ],
  requiresConsent: true,
  logsRetentionDays: 365
};

// ============================================================================
// URL Validation & SSRF Protection
// ============================================================================

const validateAndNormalizeUrl = async (url) => {
  // Step 1: URL normalization
  const urlSchema = z.string().url().min(1).max(2048);
  const validated = urlSchema.parse(url);
  
  const parsedUrl = new URL(validated);
  
  // Step 2: Block private IP ranges (SSRF protection)
  const privateIPRanges = [
    /^127\./,
    /^10\./,
    /^172\.(1[6-9]|2[0-9]|3[0-1])\./,
    /^192\.168\./,
    /^169\.254\./,
    /^::1$/,
    /^fc00:/,
    /^fe80:/
  ];
  
  const hostname = parsedUrl.hostname;
  const dns = await import('dns/promises');
  
  try {
    const addresses = await dns.resolve4(hostname);
    for (const ip of addresses) {
      if (privateIPRanges.some(pattern => pattern.test(ip))) {
        throw new Error('Private IP addresses are not allowed (SSRF protection)');
      }
    }
  } catch (error) {
    if (error.code === 'ENOTFOUND') {
      throw new Error('Domain not found');
    }
    throw error;
  }
  
  // Step 3: Ensure HTTPS for production scans
  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new Error('Only HTTP/HTTPS protocols are supported');
  }
  
  return {
    originalUrl: validated,
    normalizedUrl: parsedUrl.toString(),
    hostname: parsedUrl.hostname,
    protocol: parsedUrl.protocol
  };
};

// ============================================================================
// Request Schema Validation
// ============================================================================

const scanRequestSchema = z.object({
  url: z.string().url(),
  consent: z.boolean().refine(val => val === true, {
    message: 'Legal authorization consent is required'
  }),
  userId: z.string().optional(),
  scanType: z.enum(['basic', 'comprehensive', 'compliance']).default('comprehensive')
});

// ============================================================================
// API Server Setup
// ============================================================================

const fastify = Fastify({
  logger: true,
  trustProxy: true,
  bodyLimit: 1048576 // 1MB
});

// Database connection
const db = new Pool({
  host: process.env.DB_HOST || 'localhost',
  database: process.env.DB_NAME || 'security_scanner',
  user: process.env.DB_USER || 'scanner',
  password: process.env.DB_PASSWORD,
  max: 20
});

// Redis for job queuing
const redis = new Redis({
  host: process.env.REDIS_HOST || 'localhost',
  port: parseInt(process.env.REDIS_PORT || '6379'),
  password: process.env.REDIS_PASSWORD || '',
  retryStrategy: function(times) {
    if (times > 5) return null; // Stop retrying after 5 attempts
    return Math.min(times * 50, 2000);
  }
});

// ============================================================================
// Rate Limiting (Security Protection)
// ============================================================================

const rateLimitStore = new Map();

const checkRateLimit = (ip, limit = 10, windowMs = 60000) => {
  const now = Date.now();
  const key = `ratelimit:${ip}`;
  
  const record = rateLimitStore.get(key) || { count: 0, resetTime: now + windowMs };
  
  if (now > record.resetTime) {
    record.count = 0;
    record.resetTime = now + windowMs;
  }
  
  record.count++;
  rateLimitStore.set(key, record);
  
  if (record.count > limit) {
    throw new Error('Rate limit exceeded. Please try again later.');
  }
  
  return {
    remaining: limit - record.count,
    resetTime: record.resetTime
  };
};

// ============================================================================
// Audit Logging (Legal Compliance)
// ============================================================================

const logScanRequest = async (data) => {
  const logEntry = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    url: data.url,
    ip: data.ip,
    userAgent: data.userAgent,
    userId: data.userId,
    consentGiven: data.consent,
    scanType: data.scanType,
    status: data.status,
    requestHash: crypto.createHash('sha256').update(JSON.stringify(data)).digest('hex')
  };
  
  await db.query(
    `INSERT INTO scan_audit_log 
     (id, timestamp, url, ip, user_agent, user_id, consent_given, scan_type, status, request_hash)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
    [
      logEntry.id,
      logEntry.timestamp,
      logEntry.url,
      logEntry.ip,
      logEntry.userAgent,
      logEntry.userId,
      logEntry.consentGiven,
      logEntry.scanType,
      logEntry.status,
      logEntry.requestHash
    ]
  );
  
  return logEntry.id;
};

// ============================================================================
// Scan Orchestration
// ============================================================================

const enqueueScan = async (scanRequest) => {
  const scanId = crypto.randomUUID();
  const scanJob = {
    id: scanId,
    ...scanRequest,
    status: 'queued',
    createdAt: new Date().toISOString()
  };
  
  // Push to Redis queue
  await redis.lpush('scan_queue', JSON.stringify(scanJob));
  
  // Store in database
  await db.query(
    `INSERT INTO scans (id, url, status, created_at, scan_type)
     VALUES ($1, $2, $3, $4, $5)`,
    [scanId, scanRequest.normalizedUrl, 'queued', scanJob.createdAt, scanRequest.scanType]
  );
  
  return scanId;
};

// ============================================================================
// API Endpoints
// ============================================================================

// Health check
fastify.get('/health', async (request, reply) => {
  return { status: 'healthy', timestamp: new Date().toISOString() };
});

// Submit scan request
fastify.post('/api/v1/scan', async (request, reply) => {
  try {
    const ip = request.ip;
    const userAgent = request.headers['user-agent'];
    
    // Rate limiting
    checkRateLimit(ip, 10, 60000);
    
    // Validate request
    const validatedData = scanRequestSchema.parse(request.body);
    
    // Validate and normalize URL
    const urlData = await validateAndNormalizeUrl(validatedData.url);
    
    // Log request (legal compliance)
    const auditId = await logScanRequest({
      ...validatedData,
      ...urlData,
      ip,
      userAgent,
      status: 'accepted'
    });
    
    // Enqueue scan
    const scanId = await enqueueScan({
      ...validatedData,
      ...urlData,
      auditId
    });
    
    return {
      success: true,
      scanId,
      status: 'queued',
      message: 'Scan request accepted and queued for processing',
      estimatedTime: '30-60 seconds'
    };
    
  } catch (error) {
    fastify.log.error(error);
    
    if (error instanceof z.ZodError) {
      return reply.code(400).send({
        success: false,
        error: 'Validation failed',
        details: error.errors
      });
    }
    
    if (error.message.includes('Rate limit')) {
      return reply.code(429).send({
        success: false,
        error: error.message
      });
    }
    
    return reply.code(400).send({
      success: false,
      error: error.message
    });
  }
});

// Get scan status
fastify.get('/api/v1/scan/:scanId', async (request, reply) => {
  const { scanId } = request.params;
  
  const result = await db.query(
    'SELECT id, url, status, created_at, completed_at, score FROM scans WHERE id = $1',
    [scanId]
  );
  
  if (result.rows.length === 0) {
    return reply.code(404).send({
      success: false,
      error: 'Scan not found'
    });
  }
  
  return {
    success: true,
    scan: result.rows[0]
  };
});

// Get scan report
fastify.get('/api/v1/scan/:scanId/report', async (request, reply) => {
  const { scanId } = request.params;
  
  const result = await db.query(
    'SELECT * FROM scans WHERE id = $1 AND status = $2',
    [scanId, 'completed']
  );
  
  if (result.rows.length === 0) {
    return reply.code(404).send({
      success: false,
      error: 'Report not found or scan not completed'
    });
  }
  
  const scan = result.rows[0];
  
  // Fetch detailed findings
  const findings = await db.query(
    'SELECT * FROM scan_findings WHERE scan_id = $1 ORDER BY severity_rank DESC',
    [scanId]
  );
  
  return {
    success: true,
    report: {
      scanId: scan.id,
      url: scan.url,
      timestamp: scan.completed_at,
      score: scan.score,
      grade: scan.grade,
      findings: findings.rows,
      aiSummary: scan.ai_summary
    }
  };
});

// ============================================================================
// Server Start
// ============================================================================

const start = async () => {
  try {
    await fastify.listen({ port: 3001, host: '0.0.0.0' });
    console.log('Security Scanner API running on port 3001');
  } catch (err) {
    fastify.log.error(err);
    process.exit(1);
  }
};

start();

// ============================================================================
// Database Schema
// ============================================================================

const DATABASE_SCHEMA = `
-- Scan audit log (legal compliance)
CREATE TABLE scan_audit_log (
  id UUID PRIMARY KEY,
  timestamp TIMESTAMP NOT NULL,
  url TEXT NOT NULL,
  ip VARCHAR(45) NOT NULL,
  user_agent TEXT,
  user_id VARCHAR(255),
  consent_given BOOLEAN NOT NULL,
  scan_type VARCHAR(50) NOT NULL,
  status VARCHAR(50) NOT NULL,
  request_hash VARCHAR(64) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Scans table
CREATE TABLE scans (
  id UUID PRIMARY KEY,
  url TEXT NOT NULL,
  status VARCHAR(50) NOT NULL,
  created_at TIMESTAMP NOT NULL,
  started_at TIMESTAMP,
  completed_at TIMESTAMP,
  scan_type VARCHAR(50) NOT NULL,
  score INTEGER,
  grade VARCHAR(2),
  ai_summary JSONB,
  raw_results JSONB
);

-- Scan findings
CREATE TABLE scan_findings (
  id UUID PRIMARY KEY,
  scan_id UUID REFERENCES scans(id),
  category VARCHAR(100) NOT NULL,
  severity VARCHAR(20) NOT NULL,
  severity_rank INTEGER NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  risk TEXT,
  remediation TEXT,
  cwe VARCHAR(20),
  source VARCHAR(100),
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Indexes for performance
CREATE INDEX idx_scans_status ON scans(status);
CREATE INDEX idx_scans_created_at ON scans(created_at DESC);
CREATE INDEX idx_audit_timestamp ON scan_audit_log(timestamp DESC);
CREATE INDEX idx_findings_scan_id ON scan_findings(scan_id);
`;

export { fastify, validateAndNormalizeUrl, scanRequestSchema, LEGAL_DISCLAIMER };





