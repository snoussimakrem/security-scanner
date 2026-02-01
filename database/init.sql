-- ============================================================================
-- AI Website Security Scanner - Database Schema
-- PostgreSQL 15+
-- ============================================================================

-- ============================================================================
-- Extensions
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================================
-- Tables
-- ============================================================================

-- Users table (optional - for authentication)
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255),
    full_name VARCHAR(255),
    company VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP,
    is_active BOOLEAN DEFAULT true,
    subscription_tier VARCHAR(50) DEFAULT 'free', -- free, pro, enterprise
    scan_quota_remaining INTEGER DEFAULT 10,
    quota_reset_date DATE
);

-- Scan audit log (CRITICAL for legal compliance)
CREATE TABLE scan_audit_log (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    url TEXT NOT NULL,
    ip VARCHAR(45) NOT NULL,
    user_agent TEXT,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    consent_given BOOLEAN NOT NULL,
    scan_type VARCHAR(50) NOT NULL,
    status VARCHAR(50) NOT NULL,
    request_hash VARCHAR(64) NOT NULL,
    geolocation JSONB,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    -- Legal compliance indexes
    CONSTRAINT audit_consent_check CHECK (consent_given = true)
);

-- Scans table
CREATE TABLE scans (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'queued', -- queued, processing, completed, failed
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP,
    completed_at TIMESTAMP,
    scan_type VARCHAR(50) NOT NULL, -- basic, comprehensive, compliance
    scan_duration_seconds INTEGER,
    
    -- Results
    score INTEGER CHECK (score >= 0 AND score <= 100),
    grade VARCHAR(2) CHECK (grade IN ('A', 'B', 'C', 'D', 'F')),
    
    -- AI Analysis (stored as JSONB for flexibility)
    ai_summary JSONB,
    
    -- Raw results (for debugging)
    raw_results JSONB,
    
    -- Metadata
    scanner_version VARCHAR(50),
    error_message TEXT
);

-- Scan findings (normalized for querying)
CREATE TABLE scan_findings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    
    -- Finding details
    category VARCHAR(100) NOT NULL,
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low', 'Info')),
    severity_rank INTEGER NOT NULL, -- For sorting: Critical=4, High=3, Medium=2, Low=1, Info=0
    
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    risk TEXT,
    remediation TEXT,
    
    -- Standards mapping
    cwe VARCHAR(20),
    cvss_score DECIMAL(3,1) CHECK (cvss_score >= 0 AND cvss_score <= 10),
    owasp_category VARCHAR(100),
    
    -- Source
    source VARCHAR(100), -- Which scanner detected this
    evidence JSONB, -- Supporting data
    
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Compliance mappings
CREATE TABLE compliance_results (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    framework VARCHAR(50) NOT NULL, -- OWASP, PCI-DSS, GDPR, HIPAA
    status VARCHAR(50) NOT NULL, -- Compliant, Partially Compliant, Non-Compliant, Review Required
    issues JSONB,
    recommendations TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- API keys (for API access)
CREATE TABLE api_keys (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_hash VARCHAR(255) NOT NULL UNIQUE,
    key_prefix VARCHAR(20) NOT NULL, -- First few chars for user reference
    name VARCHAR(255), -- User-friendly name
    scopes JSONB, -- Array of allowed actions
    rate_limit_per_hour INTEGER DEFAULT 100,
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP,
    expires_at TIMESTAMP
);

-- Rate limiting (in-memory via Redis, but logged to DB for analytics)
CREATE TABLE rate_limit_events (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    ip VARCHAR(45) NOT NULL,
    user_id UUID REFERENCES users(id),
    endpoint VARCHAR(255),
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    blocked BOOLEAN DEFAULT false
);

-- Scan reports (generated PDFs)
CREATE TABLE scan_reports (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    format VARCHAR(20) NOT NULL, -- pdf, json, html
    file_path TEXT,
    file_size_bytes BIGINT,
    generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP
);

-- System alerts (for monitoring)
CREATE TABLE system_alerts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    alert_type VARCHAR(50) NOT NULL, -- high_load, worker_failure, db_connection, etc.
    severity VARCHAR(20) NOT NULL,
    message TEXT NOT NULL,
    metadata JSONB,
    resolved BOOLEAN DEFAULT false,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP
);

-- ============================================================================
-- Indexes (Performance Optimization)
-- ============================================================================

-- Scans
CREATE INDEX idx_scans_user_id ON scans(user_id);
CREATE INDEX idx_scans_status ON scans(status) WHERE status != 'completed';
CREATE INDEX idx_scans_created_at ON scans(created_at DESC);
CREATE INDEX idx_scans_url ON scans(url);
CREATE INDEX idx_scans_score ON scans(score) WHERE score IS NOT NULL;

-- Audit logs
CREATE INDEX idx_audit_timestamp ON scan_audit_log(timestamp DESC);
CREATE INDEX idx_audit_ip ON scan_audit_log(ip);
CREATE INDEX idx_audit_user_id ON scan_audit_log(user_id);
CREATE INDEX idx_audit_url ON scan_audit_log(url);

-- Findings
CREATE INDEX idx_findings_scan_id ON scan_findings(scan_id);
CREATE INDEX idx_findings_severity ON scan_findings(severity_rank DESC);
CREATE INDEX idx_findings_category ON scan_findings(category);
CREATE INDEX idx_findings_cwe ON scan_findings(cwe) WHERE cwe IS NOT NULL;

-- Compliance
CREATE INDEX idx_compliance_scan_id ON compliance_results(scan_id);
CREATE INDEX idx_compliance_framework ON compliance_results(framework);

-- Users
CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_subscription ON users(subscription_tier);

-- API Keys
CREATE INDEX idx_api_keys_user_id ON api_keys(user_id);
CREATE INDEX idx_api_keys_hash ON api_keys(key_hash);

-- ============================================================================
-- Views (For Reporting)
-- ============================================================================

-- Active scans summary
CREATE VIEW v_active_scans AS
SELECT 
    s.id,
    s.url,
    s.status,
    s.created_at,
    s.scan_type,
    u.email AS user_email,
    EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - s.created_at)) AS age_seconds
FROM scans s
LEFT JOIN users u ON s.user_id = u.id
WHERE s.status IN ('queued', 'processing')
ORDER BY s.created_at ASC;

-- Security summary by severity
CREATE VIEW v_findings_summary AS
SELECT 
    s.id AS scan_id,
    s.url,
    s.score,
    COUNT(CASE WHEN f.severity = 'Critical' THEN 1 END) AS critical_count,
    COUNT(CASE WHEN f.severity = 'High' THEN 1 END) AS high_count,
    COUNT(CASE WHEN f.severity = 'Medium' THEN 1 END) AS medium_count,
    COUNT(CASE WHEN f.severity = 'Low' THEN 1 END) AS low_count,
    COUNT(*) AS total_findings
FROM scans s
LEFT JOIN scan_findings f ON s.id = f.scan_id
WHERE s.status = 'completed'
GROUP BY s.id, s.url, s.score;

-- User statistics
CREATE VIEW v_user_stats AS
SELECT 
    u.id,
    u.email,
    u.subscription_tier,
    COUNT(s.id) AS total_scans,
    AVG(s.score) AS avg_score,
    MAX(s.created_at) AS last_scan_date
FROM users u
LEFT JOIN scans s ON u.id = s.user_id
GROUP BY u.id, u.email, u.subscription_tier;

-- ============================================================================
-- Functions
-- ============================================================================

-- Calculate severity rank from severity string
CREATE OR REPLACE FUNCTION severity_to_rank(severity VARCHAR)
RETURNS INTEGER AS $$
BEGIN
    RETURN CASE severity
        WHEN 'Critical' THEN 4
        WHEN 'High' THEN 3
        WHEN 'Medium' THEN 2
        WHEN 'Low' THEN 1
        WHEN 'Info' THEN 0
        ELSE 0
    END;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Auto-update scan duration on completion
CREATE OR REPLACE FUNCTION update_scan_duration()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.status = 'completed' AND OLD.status != 'completed' THEN
        NEW.completed_at = CURRENT_TIMESTAMP;
        IF NEW.started_at IS NOT NULL THEN
            NEW.scan_duration_seconds = EXTRACT(EPOCH FROM (NEW.completed_at - NEW.started_at));
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_update_scan_duration
    BEFORE UPDATE ON scans
    FOR EACH ROW
    EXECUTE FUNCTION update_scan_duration();

-- Auto-set severity rank when inserting findings
CREATE OR REPLACE FUNCTION set_severity_rank()
RETURNS TRIGGER AS $$
BEGIN
    NEW.severity_rank = severity_to_rank(NEW.severity);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_set_severity_rank
    BEFORE INSERT OR UPDATE ON scan_findings
    FOR EACH ROW
    EXECUTE FUNCTION set_severity_rank();

-- ============================================================================
-- Seed Data (Development Only)
-- ============================================================================

-- Create test user
INSERT INTO users (email, full_name, subscription_tier, scan_quota_remaining)
VALUES ('test@example.com', 'Test User', 'pro', 100)
ON CONFLICT DO NOTHING;

-- ============================================================================
-- Data Retention Policy
-- ============================================================================

-- Function to cleanup old data (run daily via cron)
CREATE OR REPLACE FUNCTION cleanup_old_data()
RETURNS void AS $$
BEGIN
    -- Delete scans older than 90 days for free tier
    DELETE FROM scans 
    WHERE created_at < CURRENT_TIMESTAMP - INTERVAL '90 days'
    AND user_id IN (SELECT id FROM users WHERE subscription_tier = 'free');
    
    -- Delete old rate limit events (older than 30 days)
    DELETE FROM rate_limit_events
    WHERE timestamp < CURRENT_TIMESTAMP - INTERVAL '30 days';
    
    -- Delete expired reports
    DELETE FROM scan_reports
    WHERE expires_at < CURRENT_TIMESTAMP;
    
    -- Archive old audit logs to separate table (optional)
    -- Keep audit logs forever for legal compliance
    
    RAISE NOTICE 'Cleanup completed at %', CURRENT_TIMESTAMP;
END;
$$ LANGUAGE plpgsql;

-- ============================================================================
-- Security Policies (Row Level Security - Optional)
-- ============================================================================

-- Enable RLS on sensitive tables
ALTER TABLE scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_findings ENABLE ROW LEVEL SECURITY;

-- Policy: Users can only see their own scans
CREATE POLICY scans_user_isolation ON scans
    FOR ALL
    USING (user_id = current_setting('app.user_id')::UUID);

-- Policy: Users can only see findings from their scans
CREATE POLICY findings_user_isolation ON scan_findings
    FOR ALL
    USING (scan_id IN (SELECT id FROM scans WHERE user_id = current_setting('app.user_id')::UUID));

-- ============================================================================
-- Analytics Queries (Examples)
-- ============================================================================

-- Top vulnerable categories
CREATE VIEW v_top_vulnerabilities AS
SELECT 
    category,
    COUNT(*) AS occurrence_count,
    AVG(CASE severity
        WHEN 'Critical' THEN 4
        WHEN 'High' THEN 3
        WHEN 'Medium' THEN 2
        WHEN 'Low' THEN 1
        ELSE 0
    END) AS avg_severity
FROM scan_findings
GROUP BY category
ORDER BY occurrence_count DESC
LIMIT 10;

-- Daily scan statistics
CREATE VIEW v_daily_stats AS
SELECT 
    DATE(created_at) AS scan_date,
    COUNT(*) AS total_scans,
    COUNT(CASE WHEN status = 'completed' THEN 1 END) AS completed_scans,
    COUNT(CASE WHEN status = 'failed' THEN 1 END) AS failed_scans,
    AVG(score) AS avg_score,
    AVG(scan_duration_seconds) AS avg_duration_seconds
FROM scans
WHERE created_at > CURRENT_DATE - INTERVAL '30 days'
GROUP BY DATE(created_at)
ORDER BY scan_date DESC;

-- ============================================================================
-- Backup & Restore Commands
-- ============================================================================

-- Backup (run from host)
-- pg_dump -U scanner security_scanner > backup_$(date +%Y%m%d).sql

-- Restore (run from host)
-- psql -U scanner security_scanner < backup_20260131.sql

-- Backup specific tables
-- pg_dump -U scanner -t scan_audit_log security_scanner > audit_backup.sql

-- ============================================================================
-- Monitoring Queries
-- ============================================================================

-- Check for stuck scans (processing for > 5 minutes)
CREATE VIEW v_stuck_scans AS
SELECT 
    id,
    url,
    status,
    created_at,
    EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - created_at)) / 60 AS minutes_elapsed
FROM scans
WHERE status IN ('queued', 'processing')
    AND created_at < CURRENT_TIMESTAMP - INTERVAL '5 minutes';

-- Database size
CREATE VIEW v_database_size AS
SELECT 
    pg_size_pretty(pg_database_size('security_scanner')) AS database_size;

-- Table sizes
CREATE VIEW v_table_sizes AS
SELECT 
    schemaname,
    tablename,
    pg_size_pretty(pg_total_relation_size(schemaname || '.' || tablename)) AS size
FROM pg_tables
WHERE schemaname = 'public'
ORDER BY pg_total_relation_size(schemaname || '.' || tablename) DESC;

-- ============================================================================
-- Grant Permissions
-- ============================================================================

-- Grant necessary permissions to scanner user
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO scanner;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO scanner;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO scanner;

-- ============================================================================
-- Comments (Documentation)
-- ============================================================================

COMMENT ON TABLE scan_audit_log IS 'Legal compliance log - DO NOT DELETE - retained for 365+ days';
COMMENT ON COLUMN scan_audit_log.consent_given IS 'MUST be true for legal compliance';
COMMENT ON COLUMN scan_audit_log.request_hash IS 'SHA-256 hash for tamper detection';

COMMENT ON TABLE scans IS 'Main scan records with results and AI analysis';
COMMENT ON COLUMN scans.status IS 'queued -> processing -> completed/failed';

COMMENT ON TABLE scan_findings IS 'Individual security findings from scans';
COMMENT ON COLUMN scan_findings.severity_rank IS 'Auto-calculated: Critical=4, High=3, Medium=2, Low=1, Info=0';

-- ============================================================================
-- Database Setup Complete
-- ============================================================================

SELECT 'Database schema initialized successfully!' AS status;
