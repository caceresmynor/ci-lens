import { describe, expect, it } from "vitest";
import type { Finding } from "../shared/pipelineTypes";
import { auditPipeline } from "./auditor";
import { ALL_RULE_IDS, getSuggestedPatch } from "./patches";
import { VULNERABLE_SAMPLES } from "./samples";

function buildMockFinding(ruleId: string, snippet: string): Finding {
  return {
    id: `${ruleId}-L10`,
    ruleId,
    severity: "high",
    title: `Mock finding for ${ruleId}`,
    line: 10,
    snippet,
    owaspCicd: "CICD-SEC-3",
    cwe: "CWE-829",
    message: "Descripción de prueba",
    remediation: "Remediación de prueba",
  };
}

describe("diff patch engine (src/engine/patches.ts)", () => {
  it("covers all 22 static rules without throwing and generates valid unified diffs", () => {
    expect(ALL_RULE_IDS).toHaveLength(22);

    for (const ruleId of ALL_RULE_IDS) {
      const finding = buildMockFinding(ruleId, "example: vulnerable-line");
      const patch = getSuggestedPatch(finding);

      expect(patch.ruleId).toBe(ruleId);
      expect(patch.summary.trim().length).toBeGreaterThan(10);
      expect(patch.lines.length).toBeGreaterThanOrEqual(2);
      expect(patch.lines.some((line) => line.kind === "add")).toBe(true);
      expect(patch.unifiedDiff.startsWith("@@ -10,")).toBe(true);
      expect(patch.unifiedDiff).toContain("+ ");
    }
  });

  it("contextualizes GHA-003 with pinned 40-char SHA for known actions", () => {
    const finding = buildMockFinding("GHA-003", "- uses: actions/checkout@v4");
    const patch = getSuggestedPatch(finding);

    expect(patch.unifiedDiff).toContain("- - uses: actions/checkout@v4");
    expect(patch.unifiedDiff).toContain(
      "+ - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4",
    );
  });

  it("contextualizes GHA-002 for both write-all and missing permissions", () => {
    const writeAll = getSuggestedPatch(
      buildMockFinding("GHA-002", "permissions: write-all"),
    );
    expect(writeAll.unifiedDiff).toContain("- permissions: write-all");
    expect(writeAll.unifiedDiff).toContain("+   contents: read");

    const missing = getSuggestedPatch(
      buildMockFinding("GHA-002", "name: CI"),
    );
    expect(missing.unifiedDiff).toContain("  name: CI");
    expect(missing.unifiedDiff).toContain("+ permissions:");
  });

  it("contextualizes DOC-001 with pinned base image digest suggestion", () => {
    const patch = getSuggestedPatch(
      buildMockFinding("DOC-001", "FROM node:latest"),
    );
    expect(patch.unifiedDiff).toContain("- FROM node:latest");
    expect(patch.unifiedDiff).toContain(
      "+ FROM node:22.14-alpine3.21@sha256:<digest-inmutable>",
    );
  });

  it("produces valid suggested patches for every finding across all 3 vulnerable samples", () => {
    for (const sample of VULNERABLE_SAMPLES) {
      const result = auditPipeline({ content: sample.content });
      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.report.findings.length).toBeGreaterThan(0);
        for (const finding of result.report.findings) {
          const patch = getSuggestedPatch(finding);
          expect(patch.ruleId).toBe(finding.ruleId);
          expect(patch.unifiedDiff).toContain(`@@ -${finding.line},`);
        }
      }
    }
  });
});
