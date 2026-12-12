import type {
  AuditGrade,
  AuditSeveritySummary,
  Finding,
  FindingSeverity,
} from "../shared/pipelineTypes";

export const SEVERITY_PENALTIES: Readonly<Record<FindingSeverity, number>> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 4,
  info: 0,
};

const SEVERITY_ORDER: Readonly<Record<FindingSeverity, number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export function calculateScore(findings: readonly Finding[]): number {
  let totalPenalty = 0;
  for (const finding of findings) {
    totalPenalty += SEVERITY_PENALTIES[finding.severity];
  }
  const rawScore = 100 - totalPenalty;
  if (rawScore < 0) {
    return 0;
  }
  if (rawScore > 100) {
    return 100;
  }
  return rawScore;
}

export function mapScoreToGrade(score: number): AuditGrade {
  if (score >= 95) {
    return "A+";
  }
  if (score >= 90) {
    return "A";
  }
  if (score >= 80) {
    return "B";
  }
  if (score >= 70) {
    return "C";
  }
  if (score >= 60) {
    return "D";
  }
  return "F";
}

export function summarizeSeverities(
  findings: readonly Finding[],
): AuditSeveritySummary {
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let info = 0;

  for (const finding of findings) {
    switch (finding.severity) {
      case "critical":
        critical += 1;
        break;
      case "high":
        high += 1;
        break;
      case "medium":
        medium += 1;
        break;
      case "low":
        low += 1;
        break;
      case "info":
        info += 1;
        break;
    }
  }

  return { critical, high, medium, low, info };
}

export function sortFindingsDeterministically(
  findings: readonly Finding[],
): readonly Finding[] {
  return [...findings].sort((a, b) => {
    const severityDelta =
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (severityDelta !== 0) {
      return severityDelta;
    }
    if (a.line !== b.line) {
      return a.line - b.line;
    }
    return a.ruleId.localeCompare(b.ruleId);
  });
}
