export const SERVICE_NAME = "ci-lens" as const;
export const SERVICE_VERSION = "0.1.0" as const;

export const PIPELINE_TARGETS = [
  "github-actions",
  "azure-pipelines",
  "dockerfile",
] as const;

export type PipelineTarget = (typeof PIPELINE_TARGETS)[number];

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

export interface Finding {
  readonly id: string;
  readonly ruleId: string;
  readonly severity: FindingSeverity;
  readonly title: string;
  readonly line: number;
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
  readonly target: PipelineTarget;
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

export interface HealthResponse {
  readonly status: "ok";
  readonly service: typeof SERVICE_NAME;
  readonly version: string;
}

export interface ApiErrorResponse {
  readonly code: string;
  readonly error: string;
}
