-- ci-lens v1.0.0 — Strictly Anonymous Aggregate Telemetry (Zero PII & Zero-Code-Retention)
-- NEVER stores YAML, Dockerfiles, filenames, code snippets, client IPs, or User-Agent strings.

CREATE TABLE IF NOT EXISTS ci_telemetry (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  event_type TEXT NOT NULL CHECK (event_type IN ('audit', 'builder')),
  target TEXT NOT NULL CHECK (target IN ('github-actions', 'azure-pipelines', 'dockerfile')),
  stack TEXT CHECK (stack IS NULL OR stack IN ('node', 'python', 'dotnet', 'docker-terraform')),
  score INTEGER NOT NULL CHECK (score >= 0 AND score <= 100),
  grade TEXT NOT NULL CHECK (grade IN ('A+', 'A', 'B', 'C', 'D', 'F')),
  critical_count INTEGER NOT NULL CHECK (critical_count >= 0 AND critical_count <= 500),
  high_count INTEGER NOT NULL CHECK (high_count >= 0 AND high_count <= 500),
  medium_count INTEGER NOT NULL CHECK (medium_count >= 0 AND medium_count <= 500),
  low_count INTEGER NOT NULL CHECK (low_count >= 0 AND low_count <= 500),
  top_rule_id TEXT CHECK (
    top_rule_id IS NULL OR top_rule_id IN (
      'GHA-001', 'GHA-002', 'GHA-003', 'GHA-004', 'GHA-005', 'GHA-006', 'GHA-007', 'GHA-008',
      'AZP-001', 'AZP-002', 'AZP-003', 'AZP-004', 'AZP-005', 'AZP-006', 'AZP-007',
      'DOC-001', 'DOC-002', 'DOC-003', 'DOC-004', 'DOC-005', 'DOC-006', 'DOC-007'
    )
  )
);

CREATE INDEX IF NOT EXISTS idx_ci_telemetry_event_type ON ci_telemetry (event_type);
CREATE INDEX IF NOT EXISTS idx_ci_telemetry_target ON ci_telemetry (target);
CREATE INDEX IF NOT EXISTS idx_ci_telemetry_top_rule_id ON ci_telemetry (top_rule_id);
