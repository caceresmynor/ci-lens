import { describe, expect, it } from "vitest";
import {
  BUILDER_PLATFORMS,
  BUILDER_STACKS,
  type SecurityGates,
} from "../shared/pipelineTypes";
import { auditPipeline } from "./auditor";
import { DEFAULT_BUILDER_GATES, generatePipeline } from "./builder";

const ALL_GATES_ENABLED: SecurityGates = {
  leastPrivilege: true,
  pinActions: true,
  gitleaks: true,
  trivy: true,
  opengrep: true,
  sarifUpload: true,
  sbom: true,
};

const MINIMAL_HARDENED_GATES: SecurityGates = {
  leastPrivilege: true,
  pinActions: true,
  gitleaks: false,
  trivy: false,
  opengrep: false,
  sarifUpload: false,
  sbom: false,
};

describe("hardened pipeline builder self-consistency", () => {
  it("achieves 100/100 (A+) and 0 findings across all 8 platform x stack combinations with default hardened gates", () => {
    let testedCombinations = 0;

    for (const target of BUILDER_PLATFORMS) {
      for (const stack of BUILDER_STACKS) {
        testedCombinations += 1;
        const generated = generatePipeline({
          target,
          stack,
          gates: DEFAULT_BUILDER_GATES,
        });

        const audit = auditPipeline({ content: generated.yaml });
        expect(audit.ok).toBe(true);
        if (audit.ok) {
          expect(audit.report.target).toBe(target);
          expect(audit.report.score).toBe(100);
          expect(audit.report.grade).toBe("A+");
          expect(audit.report.summary.critical).toBe(0);
          expect(audit.report.summary.high).toBe(0);
          expect(audit.report.summary.medium).toBe(0);
          expect(audit.report.findings).toHaveLength(0);
        }
      }
    }

    expect(testedCombinations).toBe(8);
  });

  it("achieves 100/100 (A+) across all 8 combinations with all 7 gates enabled and with minimal hardened gates", () => {
    for (const gatePreset of [ALL_GATES_ENABLED, MINIMAL_HARDENED_GATES]) {
      for (const target of BUILDER_PLATFORMS) {
        for (const stack of BUILDER_STACKS) {
          const generated = generatePipeline({
            target,
            stack,
            gates: gatePreset,
          });
          const audit = auditPipeline({
            content: generated.yaml,
            target,
          });
          expect(audit.ok).toBe(true);
          if (audit.ok) {
            expect(audit.report.score).toBe(100);
            expect(audit.report.grade).toBe("A+");
            expect(audit.report.findings).toHaveLength(0);
          }
        }
      }
    }
  });

  it("drops score and triggers GHA-002 when leastPrivilege is disabled on GitHub Actions", () => {
    const generated = generatePipeline({
      target: "github-actions",
      stack: "node",
      gates: { ...DEFAULT_BUILDER_GATES, leastPrivilege: false },
    });

    expect(generated.yaml).toContain("permissions: write-all");

    const audit = auditPipeline({ content: generated.yaml });
    expect(audit.ok).toBe(true);
    if (audit.ok) {
      expect(audit.report.score).toBeLessThan(100);
      expect(audit.report.findings.some((f) => f.ruleId === "GHA-002")).toBe(
        true,
      );
    }
  });

  it("drops score and triggers GHA-003 & GHA-008 when pinActions is disabled on GitHub Actions", () => {
    const generated = generatePipeline({
      target: "github-actions",
      stack: "python",
      gates: { ...DEFAULT_BUILDER_GATES, pinActions: false },
    });

    expect(generated.yaml).toContain("actions/checkout@v4");
    expect(generated.yaml).toContain("ubuntu-latest");

    const audit = auditPipeline({ content: generated.yaml });
    expect(audit.ok).toBe(true);
    if (audit.ok) {
      expect(audit.report.score).toBeLessThan(80);
      const rules = new Set(audit.report.findings.map((f) => f.ruleId));
      expect(rules.has("GHA-003")).toBe(true);
      expect(rules.has("GHA-008")).toBe(true);
    }
  });

  it("drops score and triggers AZP-001 when leastPrivilege is disabled on Azure Pipelines", () => {
    const generated = generatePipeline({
      target: "azure-pipelines",
      stack: "dotnet",
      gates: { ...DEFAULT_BUILDER_GATES, leastPrivilege: false },
    });

    expect(generated.yaml).toContain("persistCredentials: true");

    const audit = auditPipeline({ content: generated.yaml });
    expect(audit.ok).toBe(true);
    if (audit.ok) {
      expect(audit.report.score).toBeLessThan(100);
      expect(audit.report.findings.some((f) => f.ruleId === "AZP-001")).toBe(
        true,
      );
    }
  });

  it("drops score and triggers AZP-005, AZP-006, and AZP-007 when pinActions is disabled on Azure Pipelines", () => {
    const generated = generatePipeline({
      target: "azure-pipelines",
      stack: "docker-terraform",
      gates: { ...DEFAULT_BUILDER_GATES, pinActions: false },
    });

    expect(generated.yaml).toContain("ref: refs/heads/main");
    expect(generated.yaml).toContain("ubuntu-latest");

    const audit = auditPipeline({ content: generated.yaml });
    expect(audit.ok).toBe(true);
    if (audit.ok) {
      expect(audit.report.score).toBeLessThan(80);
      const rules = new Set(audit.report.findings.map((f) => f.ruleId));
      expect(rules.has("AZP-005")).toBe(true);
      expect(rules.has("AZP-006")).toBe(true);
      expect(rules.has("AZP-007")).toBe(true);
    }
  });

  it("includes requested security gate steps cleanly in generated YAML", () => {
    const gha = generatePipeline({
      target: "github-actions",
      stack: "node",
      gates: ALL_GATES_ENABLED,
    });
    expect(gha.yaml).toContain("gitleaks/gitleaks-action@");
    expect(gha.yaml).toContain("aquasecurity/trivy-action@");
    expect(gha.yaml).toContain("opengrep scan");
    expect(gha.yaml).toContain("github/codeql-action/upload-sarif@");
    expect(gha.yaml).toContain("security-events: write");
    expect(gha.yaml).toContain("anchore/sbom-action@");

    const azp = generatePipeline({
      target: "azure-pipelines",
      stack: "node",
      gates: ALL_GATES_ENABLED,
    });
    expect(azp.yaml).toContain("zricethezav/gitleaks:");
    expect(azp.yaml).toContain("aquasec/trivy:");
    expect(azp.yaml).toContain("ghcr.io/opengrep/opengrep:");
    expect(azp.yaml).toContain("CodeAnalysisLogs");
    expect(azp.yaml).toContain("anchore/syft:");
  });
});
