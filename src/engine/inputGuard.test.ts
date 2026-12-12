import { describe, expect, it } from "vitest";
import {
  MAX_PAYLOAD_BYTES,
  MAX_PAYLOAD_LINES,
  containsForbiddenControlChars,
  countLines,
  detectPipelineTarget,
  getUtf8ByteLength,
  guardPipelineInput,
  normalizeNewlines,
} from "./inputGuard";

describe("inputGuard", () => {
  describe("newline normalization & metrics", () => {
    it("normalizes CRLF and legacy CR newlines to LF", () => {
      expect(normalizeNewlines("a\r\nb\rc\nd")).toBe("a\nb\nc\nd");
    });

    it("counts UTF-8 bytes accurately for multi-byte characters", () => {
      expect(getUtf8ByteLength("abc")).toBe(3);
      expect(getUtf8ByteLength("ñáé")).toBe(6);
      expect(getUtf8ByteLength("🔒")).toBe(4);
    });

    it("counts lines deterministically", () => {
      expect(countLines("")).toBe(0);
      expect(countLines("FROM alpine:3.20")).toBe(1);
      expect(countLines("line1\nline2\nline3")).toBe(3);
    });

    it("detects null bytes and binary control chars while allowing tabs and newlines", () => {
      expect(containsForbiddenControlChars("name:\tci\r\non:\n  push:")).toBe(
        false,
      );
      expect(containsForbiddenControlChars("FROM alpine\u0000")).toBe(true);
      expect(containsForbiddenControlChars("run: echo \u0007bell")).toBe(true);
    });
  });

  describe("format auto-detection", () => {
    it("detects GitHub Actions workflows", () => {
      const yaml = [
        "name: CI",
        "on: [push, pull_request]",
        "permissions:",
        "  contents: read",
        "jobs:",
        "  test:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v4",
      ].join("\n");

      const detection = detectPipelineTarget(yaml);
      expect(detection.target).toBe("github-actions");
      expect(detection.confidence).toBe("high");
      expect(detection.signals.length).toBeGreaterThan(0);
    });

    it("detects Azure Pipelines YAML", () => {
      const yaml = [
        "trigger:",
        "  - main",
        "pool:",
        "  vmImage: ubuntu-latest",
        "steps:",
        "  - task: NodeTool@0",
        "    displayName: Install Node",
      ].join("\n");

      const detection = detectPipelineTarget(yaml);
      expect(detection.target).toBe("azure-pipelines");
      expect(detection.confidence).toBe("high");
    });

    it("detects Dockerfiles including comments and leading ARG", () => {
      const dockerfile = [
        "# syntax=docker/dockerfile:1",
        "ARG NODE_VERSION=22",
        "FROM node:22-alpine",
        "WORKDIR /app",
        "COPY package*.json ./",
        "USER node",
        'CMD ["node", "index.js"]',
      ].join("\n");

      const detection = detectPipelineTarget(dockerfile);
      expect(detection.target).toBe("dockerfile");
      expect(detection.confidence).toBe("high");
    });

    it("returns null target for unrecognized plain text", () => {
      const detection = detectPipelineTarget(
        "Este texto no corresponde a ningún archivo de CI/CD.",
      );
      expect(detection.target).toBeNull();
      expect(detection.confidence).toBe("none");
    });
  });

  describe("validation & DoS/ReDoS defenses", () => {
    it("rejects non-object or malformed payloads via Zod", () => {
      const nonObject = guardPipelineInput(null);
      expect(nonObject.ok).toBe(false);
      if (!nonObject.ok) {
        expect(nonObject.code).toBe("INVALID_INPUT");
      }

      const invalidTarget = guardPipelineInput({
        content: "FROM alpine:3.20",
        target: "jenkins",
      });
      expect(invalidTarget.ok).toBe(false);
      if (!invalidTarget.ok) {
        expect(invalidTarget.code).toBe("INVALID_INPUT");
      }
    });

    it("rejects empty and whitespace-only inputs", () => {
      const empty = guardPipelineInput({ content: "" });
      expect(empty.ok).toBe(false);
      if (!empty.ok) {
        expect(empty.code).toBe("EMPTY_INPUT");
      }

      const whitespace = guardPipelineInput({ content: "   \r\n\t  \n" });
      expect(whitespace.ok).toBe(false);
      if (!whitespace.ok) {
        expect(whitespace.code).toBe("EMPTY_INPUT");
      }
    });

    it("rejects payloads containing null bytes or binary control characters", () => {
      const result = guardPipelineInput({
        content: "FROM alpine:3.20\nRUN echo hi\u0000",
      });
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.code).toBe("BINARY_OR_CONTROL_CHARS");
      }
    });

    it("accepts payloads at exactly 64 KB and rejects payloads above 64 KB", () => {
      const prefix = "FROM alpine:3.20\n# ";
      const exactContent =
        prefix + "a".repeat(MAX_PAYLOAD_BYTES - getUtf8ByteLength(prefix));
      expect(getUtf8ByteLength(exactContent)).toBe(MAX_PAYLOAD_BYTES);

      const okResult = guardPipelineInput({ content: exactContent });
      expect(okResult.ok).toBe(true);
      if (okResult.ok) {
        expect(okResult.byteSize).toBe(MAX_PAYLOAD_BYTES);
        expect(okResult.detectedTarget).toBe("dockerfile");
      }

      const tooLarge = guardPipelineInput({ content: `${exactContent}x` });
      expect(tooLarge.ok).toBe(false);
      if (!tooLarge.ok) {
        expect(tooLarge.code).toBe("PAYLOAD_TOO_LARGE");
        expect(tooLarge.byteSize).toBe(MAX_PAYLOAD_BYTES + 1);
      }
    });

    it("enforces UTF-8 byte limits on multi-byte payloads", () => {
      // Each emoji is 4 UTF-8 bytes, so 16385 emojis exceed 64 KB even though .length < 65536
      const emojiPayload = "🔒".repeat(MAX_PAYLOAD_BYTES / 4 + 1);
      const result = guardPipelineInput({ content: emojiPayload });
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.code).toBe("PAYLOAD_TOO_LARGE");
      }
    });

    it("accepts payloads at exactly 1500 lines and rejects 1501 lines", () => {
      const exactLines = [
        "FROM alpine:3.20",
        ...Array.from({ length: MAX_PAYLOAD_LINES - 1 }, () => "# ok"),
      ].join("\n");

      const okResult = guardPipelineInput({ content: exactLines });
      expect(okResult.ok).toBe(true);
      if (okResult.ok) {
        expect(okResult.lineCount).toBe(MAX_PAYLOAD_LINES);
      }

      const tooManyLines = guardPipelineInput({
        content: `${exactLines}\n# overflow`,
      });
      expect(tooManyLines.ok).toBe(false);
      if (!tooManyLines.ok) {
        expect(tooManyLines.code).toBe("TOO_MANY_LINES");
        expect(tooManyLines.lineCount).toBe(MAX_PAYLOAD_LINES + 1);
      }
    });

    it("handles pathological ReDoS-like YAML lines in linear time", () => {
      const maliciousLine = `  - run: ${"a".repeat(5000)}:${" ".repeat(2000)}${"!".repeat(2000)}`;
      const payload = `on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n${maliciousLine}`;

      const startedAt = performance.now();
      const result = guardPipelineInput({ content: payload });
      const elapsedMs = performance.now() - startedAt;

      expect(result.ok).toBe(true);
      expect(elapsedMs).toBeLessThan(200);
      if (result.ok) {
        expect(result.detectedTarget).toBe("github-actions");
      }
    });

    it("respects an explicit target override while preserving auto-detection metadata", () => {
      const result = guardPipelineInput({
        content: "FROM alpine:3.20\r\nUSER nobody\r\n",
        target: "github-actions",
      });

      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.target).toBe("github-actions");
        expect(result.detectedTarget).toBe("dockerfile");
        expect(result.content).toBe("FROM alpine:3.20\nUSER nobody\n");
      }
    });
  });
});
