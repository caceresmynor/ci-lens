import { describe, expect, it } from "vitest";
import { auditPipeline } from "./auditor";
import { VULNERABLE_SAMPLES, getSampleByTarget } from "./samples";
import { calculateScore, mapScoreToGrade } from "./scoring";

describe("scoring", () => {
  it("maps scores to exact A+ through F grades", () => {
    expect(mapScoreToGrade(100)).toBe("A+");
    expect(mapScoreToGrade(95)).toBe("A+");
    expect(mapScoreToGrade(94)).toBe("A");
    expect(mapScoreToGrade(90)).toBe("A");
    expect(mapScoreToGrade(89)).toBe("B");
    expect(mapScoreToGrade(80)).toBe("B");
    expect(mapScoreToGrade(79)).toBe("C");
    expect(mapScoreToGrade(70)).toBe("C");
    expect(mapScoreToGrade(69)).toBe("D");
    expect(mapScoreToGrade(60)).toBe("D");
    expect(mapScoreToGrade(59)).toBe("F");
    expect(mapScoreToGrade(0)).toBe("F");
  });

  it("clamps score at 0 when penalties exceed 100", () => {
    const sample = getSampleByTarget("github-actions");
    expect(sample).toBeDefined();
    if (sample !== undefined) {
      const result = auditPipeline({ content: sample.content });
      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(calculateScore(result.report.findings)).toBe(result.report.score);
        expect(result.report.score).toBeGreaterThanOrEqual(0);
        expect(result.report.score).toBeLessThanOrEqual(100);
      }
    }
  });
});

describe("GitHub Actions rules (GHA-001 to GHA-008)", () => {
  const HARDENED_GHA = `name: Hardened CI
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - name: Safe env handling
        env:
          PR_TITLE: \${{ github.event.pull_request.title }}
          API_TOKEN: \${{ secrets.API_TOKEN }}
        run: |
          echo "Running tests"
`;

  it("scores 100/100 (A+) with zero findings on a hardened GitHub Actions workflow", () => {
    const res = auditPipeline({ content: HARDENED_GHA });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.report.target).toBe("github-actions");
      expect(res.report.findings).toHaveLength(0);
      expect(res.report.score).toBe(100);
      expect(res.report.grade).toBe("A+");
    }
  });

  it("detects GHA-001 (pull_request_target), GHA-002 (write-all), GHA-003 (unpinned SHA), GHA-004 (script injection), GHA-005 (secrets), GHA-006 (curl|bash), GHA-007 (timeout), GHA-008 (self-hosted)", () => {
    const vulnerable = [
      "name: Vuln",
      "on:",
      "  pull_request_target:",
      "permissions: write-all",
      "jobs:",
      "  build:",
      "    runs-on: self-hosted",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with:",
      "          ref: ${{ github.event.pull_request.head.sha }}",
      "      - name: Unsafe",
      "        env:",
      '          API_SECRET: "ghp_fakeLiteralSecretValue1234"',
      "        run: |",
      '          echo "${{ github.event.issue.title }}"',
      '          echo "${{ secrets.DEPLOY_KEY }}"',
      "          curl -fsSL https://example.invalid/x.sh | bash",
    ].join("\n");

    const res = auditPipeline({ content: vulnerable });
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    const byRule = new Map(res.report.findings.map((f) => [f.ruleId, f]));

    expect(byRule.get("GHA-001")).toMatchObject({
      severity: "critical",
      owaspCicd: "CICD-SEC-4",
      cwe: "CWE-829",
      line: 3,
    });
    expect(byRule.get("GHA-002")).toMatchObject({
      severity: "high",
      owaspCicd: "CICD-SEC-2",
      cwe: "CWE-250",
      line: 4,
    });
    expect(byRule.get("GHA-003")).toMatchObject({
      severity: "high",
      owaspCicd: "CICD-SEC-3",
      cwe: "CWE-829",
      line: 9,
    });
    expect(byRule.get("GHA-004")).toMatchObject({
      severity: "critical",
      owaspCicd: "CICD-SEC-4",
      cwe: "CWE-78",
      line: 16,
    });

    const gha005Findings = res.report.findings.filter(
      (f) => f.ruleId === "GHA-005",
    );
    expect(gha005Findings).toHaveLength(2);
    expect(gha005Findings.map((f) => f.line)).toEqual([14, 17]);
    // Secret literal should be redacted in snippet
    expect(gha005Findings[0]?.snippet).not.toContain("ghp_fakeLiteralSecretValue1234");
    expect(gha005Findings[0]?.snippet).toContain("[REDACTED]");

    expect(byRule.get("GHA-006")).toMatchObject({
      severity: "high",
      owaspCicd: "CICD-SEC-3",
      cwe: "CWE-829",
      line: 18,
    });
    expect(byRule.get("GHA-007")).toMatchObject({
      severity: "medium",
      owaspCicd: "CICD-SEC-7",
      cwe: "CWE-400",
      line: 6,
    });
    expect(byRule.get("GHA-008")).toMatchObject({
      severity: "medium",
      owaspCicd: "CICD-SEC-7",
      cwe: "CWE-250",
      line: 7,
    });
  });

  it("flags GHA-002 when top-level permissions block is omitted", () => {
    const missingPerms = [
      "name: No Perms",
      "on: push",
      "jobs:",
      "  test:",
      "    runs-on: ubuntu-24.04",
      "    timeout-minutes: 10",
      "    steps:",
      "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
    ].join("\n");

    const res = auditPipeline({ content: missingPerms });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.report.findings.map((f) => f.ruleId)).toEqual(["GHA-002"]);
      expect(res.report.score).toBe(85);
      expect(res.report.grade).toBe("B");
    }
  });
});

describe("Azure Pipelines rules (AZP-001 to AZP-007)", () => {
  const HARDENED_AZP = `trigger:
  - main
resources:
  repositories:
    - repository: templates
      type: git
      name: SecOps/templates
      ref: refs/tags/v1.2.0
pool:
  vmImage: 'ubuntu-24.04'
stages:
  - stage: CI
    jobs:
      - job: Build
        timeoutInMinutes: 15
        steps:
          - checkout: self
            persistCredentials: false
          - bash: |
              npm ci
              npm test
            displayName: Run tests
`;

  it("scores 100/100 (A+) with zero findings on a hardened Azure Pipeline", () => {
    const res = auditPipeline({ content: HARDENED_AZP });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.report.target).toBe("azure-pipelines");
      expect(res.report.findings).toHaveLength(0);
      expect(res.report.score).toBe(100);
      expect(res.report.grade).toBe("A+");
    }
  });

  it("detects AZP-001 through AZP-007 with accurate line numbers and OWASP/CWE metadata", () => {
    const vulnerable = [
      "trigger:",
      "  - main",
      "resources:",
      "  repositories:",
      "    - repository: sec",
      "      type: git",
      "      name: Org/sec",
      "      ref: refs/heads/main",
      "pool:",
      "  vmImage: 'ubuntu-latest'",
      "variables:",
      '  API_PAT: "literal_pat_secret_123"',
      "stages:",
      "  - stage: Build",
      "    jobs:",
      "      - job: Main",
      "        steps:",
      "          - checkout: self",
      "            persistCredentials: true",
      "          - template: steps/scan.yml@develop",
      "          - bash: |",
      '              echo "$(Build.SourceVersionMessage)"',
      '              echo "$(API_PAT)"',
      "              wget -qO- https://example.invalid/s.sh | bash",
      "            continueOnError: true",
      "          - pwsh: Invoke-Expression (irm https://example.invalid/p.ps1)",
    ].join("\n");

    const res = auditPipeline({ content: vulnerable });
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    const ruleIds = new Set(res.report.findings.map((f) => f.ruleId));
    expect(ruleIds.has("AZP-001")).toBe(true);
    expect(ruleIds.has("AZP-002")).toBe(true);
    expect(ruleIds.has("AZP-003")).toBe(true);
    expect(ruleIds.has("AZP-004")).toBe(true);
    expect(ruleIds.has("AZP-005")).toBe(true);
    expect(ruleIds.has("AZP-006")).toBe(true);
    expect(ruleIds.has("AZP-007")).toBe(true);

    const azp001 = res.report.findings.find((f) => f.ruleId === "AZP-001");
    expect(azp001).toMatchObject({
      severity: "high",
      owaspCicd: "CICD-SEC-2",
      cwe: "CWE-522",
      line: 19,
    });

    const azp002 = res.report.findings.find((f) => f.ruleId === "AZP-002");
    expect(azp002).toMatchObject({
      severity: "critical",
      owaspCicd: "CICD-SEC-4",
      cwe: "CWE-78",
      line: 22,
    });

    const azp003List = res.report.findings.filter((f) => f.ruleId === "AZP-003");
    expect(azp003List.map((f) => f.line)).toEqual([12, 23]);
    expect(azp003List[0]?.snippet).not.toContain("literal_pat_secret_123");

    const azp004List = res.report.findings.filter((f) => f.ruleId === "AZP-004");
    expect(azp004List.map((f) => f.line)).toEqual([24, 26]);

    const azp005List = res.report.findings.filter((f) => f.ruleId === "AZP-005");
    expect(azp005List.map((f) => f.line)).toEqual([8, 20]);

    const azp007 = res.report.findings.find((f) => f.ruleId === "AZP-007");
    expect(azp007).toMatchObject({
      severity: "medium",
      owaspCicd: "CICD-SEC-1",
      cwe: "CWE-269",
      line: 10,
    });
  });

  it("flags AZP-001 when checkout: self omits persistCredentials: false and AZP-007 when pool is missing", () => {
    const minimalAzp = [
      "trigger:",
      "  - main",
      "jobs:",
      "  - job: Test",
      "    timeoutInMinutes: 10",
      "    steps:",
      "      - checkout: self",
      "      - script: echo ok",
    ].join("\n");

    const res = auditPipeline({ content: minimalAzp });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.report.findings.map((f) => f.ruleId).sort()).toEqual([
        "AZP-001",
        "AZP-007",
      ]);
    }
  });
});

describe("Dockerfile rules (DOC-001 to DOC-007)", () => {
  const HARDENED_DOCKERFILE = `FROM node:22.14-alpine3.21 AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:22.14-alpine3.21
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder /app/dist ./dist
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s CMD wget -q --spider http://127.0.0.1:3000/health || exit 1
CMD ["node", "dist/server.js"]
`;

  it("scores 100/100 (A+) with zero findings on a hardened multi-stage Dockerfile", () => {
    const res = auditPipeline({ content: HARDENED_DOCKERFILE });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.report.target).toBe("dockerfile");
      expect(res.report.findings).toHaveLength(0);
      expect(res.report.score).toBe(100);
      expect(res.report.grade).toBe("A+");
    }
  });

  it("detects DOC-001 through DOC-007 with accurate line numbers and secret redaction", () => {
    const vulnerable = [
      "FROM node:latest",
      "WORKDIR /app",
      "ENV API_SECRET=super_secret_demo_value",
      "ADD https://example.invalid/tool.tar.gz /tmp/tool.tar.gz",
      "RUN apt-get update && apt-get install -y sudo && \\",
      "    curl -fsSL https://example.invalid/i.sh | sh",
      "RUN chmod 777 /app",
      "EXPOSE 22",
      "USER root",
      'CMD ["node", "server.js"]',
    ].join("\n");

    const res = auditPipeline({ content: vulnerable });
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    const byRule = new Map(res.report.findings.map((f) => [f.ruleId, f]));

    expect(byRule.get("DOC-001")).toMatchObject({
      severity: "high",
      owaspCicd: "CICD-SEC-3",
      cwe: "CWE-1104",
      line: 1,
    });
    expect(byRule.get("DOC-002")).toMatchObject({
      severity: "high",
      owaspCicd: "CICD-SEC-7",
      cwe: "CWE-250",
      line: 9,
    });
    expect(byRule.get("DOC-003")).toMatchObject({
      severity: "critical",
      owaspCicd: "CICD-SEC-6",
      cwe: "CWE-798",
      line: 3,
    });
    expect(byRule.get("DOC-003")?.snippet).not.toContain(
      "super_secret_demo_value",
    );
    expect(byRule.get("DOC-004")).toMatchObject({
      severity: "high",
      owaspCicd: "CICD-SEC-3",
      cwe: "CWE-829",
      line: 4,
    });

    const doc005List = res.report.findings.filter((f) => f.ruleId === "DOC-005");
    expect(doc005List.map((f) => f.line)).toEqual([5, 6]);

    const doc006List = res.report.findings.filter((f) => f.ruleId === "DOC-006");
    expect(doc006List.map((f) => f.line)).toEqual([7, 8]);

    expect(byRule.get("DOC-007")).toMatchObject({
      severity: "low",
      owaspCicd: "CICD-SEC-7",
      cwe: "CWE-693",
      line: 10,
    });
  });
});

describe("preloaded vulnerable samples audit", () => {
  it("flags multiple critical/high findings and low grade (F) across all 3 vulnerable samples", () => {
    for (const sample of VULNERABLE_SAMPLES) {
      const res = auditPipeline({ content: sample.content });
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.report.target).toBe(sample.target);
        expect(res.report.summary.critical + res.report.summary.high).toBeGreaterThanOrEqual(3);
        expect(res.report.score).toBeLessThan(60);
        expect(res.report.grade).toBe("F");
        for (const finding of res.report.findings) {
          expect(finding.line).toBeGreaterThanOrEqual(1);
          expect(finding.snippet.length).toBeGreaterThan(0);
        }
      }
    }
  });

  it("returns structured failure for unrecognized plain text without target override", () => {
    const res = auditPipeline({ content: "Solo texto plano sin sintaxis CI/CD." });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.code).toBe("UNRECOGNIZED_FORMAT");
    }
  });
});
