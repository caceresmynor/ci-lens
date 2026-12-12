import { describe, expect, it } from "vitest";
import { PIPELINE_TARGETS } from "../shared/pipelineTypes";
import { guardPipelineInput } from "./inputGuard";
import { VULNERABLE_SAMPLES, getSampleByTarget } from "./samples";

describe("vulnerable samples", () => {
  it("provides one preloaded vulnerable sample per supported pipeline target", () => {
    expect(VULNERABLE_SAMPLES).toHaveLength(3);

    for (const target of PIPELINE_TARGETS) {
      const sample = getSampleByTarget(target);
      expect(sample).toBeDefined();
      expect(sample?.target).toBe(target);
      expect(sample?.content.trim().length).toBeGreaterThan(0);
      expect(sample?.highlightedRisks.length).toBeGreaterThanOrEqual(3);
    }
  });

  it("passes inputGuard and auto-detects each sample with high confidence", () => {
    for (const sample of VULNERABLE_SAMPLES) {
      const guarded = guardPipelineInput({ content: sample.content });
      expect(guarded.ok).toBe(true);
      if (guarded.ok) {
        expect(guarded.detectedTarget).toBe(sample.target);
        expect(guarded.detectionConfidence).toBe("high");
        expect(guarded.target).toBe(sample.target);
      }
    }
  });

  it("includes representative insecure patterns in every sample", () => {
    const gha = getSampleByTarget("github-actions");
    expect(gha?.content).toContain("pull_request_target");
    expect(gha?.content).toContain("permissions: write-all");

    const azure = getSampleByTarget("azure-pipelines");
    expect(azure?.content).toContain("persistCredentials: true");
    expect(azure?.content).toContain("$(Build.SourceVersionMessage)");

    const docker = getSampleByTarget("dockerfile");
    expect(docker?.content).toContain("FROM node:latest");
    expect(docker?.content).toContain("ADD http://");
  });
});
