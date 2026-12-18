export const SERVICE_NAME = "ci-lens" as const;
export const SERVICE_VERSION = "1.1.0" as const;

export const LOCALES = ["es", "en"] as const;
export type Locale = (typeof LOCALES)[number];

export const PIPELINE_TARGETS = [
  "github-actions",
  "azure-pipelines",
  "dockerfile",
] as const;

export type PipelineTarget = (typeof PIPELINE_TARGETS)[number];

export const BUILDER_PLATFORMS = [
  "github-actions",
  "azure-pipelines",
] as const;

export type BuilderPlatform = (typeof BUILDER_PLATFORMS)[number];

export const BUILDER_STACKS = [
  "node",
  "python",
  "dotnet",
  "docker-terraform",
] as const;

export type BuilderStack = (typeof BUILDER_STACKS)[number];

export const SECURITY_GATE_KEYS = [
  "leastPrivilege",
  "pinActions",
  "gitleaks",
  "trivy",
  "opengrep",
  "sarifUpload",
  "sbom",
] as const;

export type SecurityGateKey = (typeof SECURITY_GATE_KEYS)[number];

export type SecurityGates = {
  readonly [K in SecurityGateKey]: boolean;
};

export const FINDING_SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
] as const;

export type FindingSeverity = (typeof FINDING_SEVERITIES)[number];

export const AUDIT_GRADES = ["A+", "A", "B", "C", "D", "F"] as const;

export type AuditGrade = (typeof AUDIT_GRADES)[number];

export const KNOWN_RULE_IDS = [
  "GHA-001",
  "GHA-002",
  "GHA-003",
  "GHA-004",
  "GHA-005",
  "GHA-006",
  "GHA-007",
  "GHA-008",
  "AZP-001",
  "AZP-002",
  "AZP-003",
  "AZP-004",
  "AZP-005",
  "AZP-006",
  "AZP-007",
  "DOC-001",
  "DOC-002",
  "DOC-003",
  "DOC-004",
  "DOC-005",
  "DOC-006",
  "DOC-007",
] as const;

export type KnownRuleId = (typeof KNOWN_RULE_IDS)[number];

export const OWASP_CICD_RISKS = [
  "CICD-SEC-1",
  "CICD-SEC-2",
  "CICD-SEC-3",
  "CICD-SEC-4",
  "CICD-SEC-5",
  "CICD-SEC-6",
  "CICD-SEC-7",
  "CICD-SEC-8",
  "CICD-SEC-9",
  "CICD-SEC-10",
] as const;

export type OwaspCicdRisk = (typeof OWASP_CICD_RISKS)[number];

export const OWASP_CICD_NAMES: Readonly<Record<OwaspCicdRisk, string>> = {
  "CICD-SEC-1": "Insufficient Flow Control Mechanisms",
  "CICD-SEC-2": "Inadequate Identity and Access Management",
  "CICD-SEC-3": "Dependency Chain Abuse",
  "CICD-SEC-4": "Poisoned Pipeline Execution (PPE)",
  "CICD-SEC-5": "Insufficient PBAC (Pipeline-Based Access Controls)",
  "CICD-SEC-6": "Insufficient Credential Hygiene",
  "CICD-SEC-7": "Insecure System Configuration",
  "CICD-SEC-8": "Ungoverned Usage of 3rd Party Services",
  "CICD-SEC-9": "Improper Artifact Integrity Validation",
  "CICD-SEC-10": "Insufficient Logging and Visibility",
};

export interface Finding {
  readonly id: string;
  readonly ruleId: string;
  readonly severity: FindingSeverity;
  readonly title: string;
  readonly line: number;
  readonly snippet: string;
  readonly owaspCicd: OwaspCicdRisk;
  readonly cwe: string;
  readonly message: string;
  readonly remediation: string;
}

export interface AuditSeveritySummary {
  readonly critical: number;
  readonly high: number;
  readonly medium: number;
  readonly low: number;
  readonly info: number;
}

export interface AuditReport {
  readonly target: PipelineTarget;
  readonly score: number;
  readonly grade: AuditGrade;
  readonly findings: readonly Finding[];
  readonly summary: AuditSeveritySummary;
  readonly lineCount: number;
  readonly byteSize: number;
  readonly engineVersion: string;
}

export interface BuilderConfig {
  readonly target: BuilderPlatform;
  readonly stack: BuilderStack;
  readonly gates: SecurityGates;
}

export interface PipelineSample {
  readonly id: string;
  readonly target: PipelineTarget;
  readonly label: string;
  readonly filename: string;
  readonly description: string;
  readonly highlightedRisks: readonly string[];
  readonly content: string;
}

export const TELEMETRY_EVENT_TYPES = ["audit", "builder"] as const;

export type TelemetryEventType = (typeof TELEMETRY_EVENT_TYPES)[number];

export interface TelemetryEventPayload {
  readonly eventType: TelemetryEventType;
  readonly target: PipelineTarget;
  readonly stack: BuilderStack | null;
  readonly score: number;
  readonly grade: AuditGrade;
  readonly criticalCount: number;
  readonly highCount: number;
  readonly mediumCount: number;
  readonly lowCount: number;
  readonly topRuleId: KnownRuleId | null;
}

export type TelemetryRecordResponse =
  | { readonly recorded: true }
  | { readonly recorded: false; readonly reason: "telemetry_disabled" };

export interface TopRuleStat {
  readonly ruleId: KnownRuleId;
  readonly count: number;
}

export interface TelemetryStatsResponse {
  readonly enabled: boolean;
  readonly totalEvents: number;
  readonly totalAudits: number;
  readonly totalBuilds: number;
  readonly averageAuditScore: number | null;
  readonly gradeDistribution: Readonly<Record<AuditGrade, number>>;
  readonly targetDistribution: Readonly<Record<PipelineTarget, number>>;
  readonly topRules: readonly TopRuleStat[];
}

export interface HealthCapabilities {
  readonly telemetry: boolean;
}

export interface HealthResponse {
  readonly status: "ok";
  readonly service: typeof SERVICE_NAME;
  readonly version: string;
  readonly capabilities: HealthCapabilities;
}

export interface ApiErrorResponse {
  readonly code: string;
  readonly error: string;
}
