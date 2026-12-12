import { z } from "zod";
import {
  PIPELINE_TARGETS,
  type PipelineTarget,
} from "../shared/pipelineTypes";

export const MAX_PAYLOAD_BYTES = 64 * 1024;
export const MAX_PAYLOAD_LINES = 1500;

export const pipelineTargetSchema = z.enum(PIPELINE_TARGETS);

export const pipelineInputSchema = z.object({
  content: z.string(),
  target: pipelineTargetSchema.optional(),
});

export type PipelineInputPayload = z.infer<typeof pipelineInputSchema>;

export type InputGuardErrorCode =
  | "INVALID_INPUT"
  | "EMPTY_INPUT"
  | "BINARY_OR_CONTROL_CHARS"
  | "PAYLOAD_TOO_LARGE"
  | "TOO_MANY_LINES";

export type DetectionConfidence = "high" | "medium" | "none";

export interface FormatDetectionResult {
  readonly target: PipelineTarget | null;
  readonly confidence: DetectionConfidence;
  readonly signals: readonly string[];
}

export type InputGuardResult =
  | {
      readonly ok: true;
      readonly content: string;
      readonly byteSize: number;
      readonly lineCount: number;
      readonly detectedTarget: PipelineTarget | null;
      readonly detectionConfidence: DetectionConfidence;
      readonly detectionSignals: readonly string[];
      readonly target: PipelineTarget | null;
    }
  | {
      readonly ok: false;
      readonly code: InputGuardErrorCode;
      readonly message: string;
      readonly byteSize: number;
      readonly lineCount: number;
    };

const utf8Encoder = new TextEncoder();

const DOCKERFILE_SECONDARY_INSTRUCTIONS = new Set<string>([
  "ADD",
  "ARG",
  "CMD",
  "COPY",
  "ENTRYPOINT",
  "ENV",
  "EXPOSE",
  "HEALTHCHECK",
  "LABEL",
  "ONBUILD",
  "RUN",
  "SHELL",
  "STOPSIGNAL",
  "USER",
  "VOLUME",
  "WORKDIR",
]);

export function getUtf8ByteLength(text: string): number {
  return utf8Encoder.encode(text).byteLength;
}

export function normalizeNewlines(text: string): string {
  return text.replace(/\r\n?/g, "\n");
}

export function countLines(normalizedText: string): number {
  if (normalizedText.length === 0) {
    return 0;
  }

  let lines = 1;
  for (let i = 0; i < normalizedText.length; i += 1) {
    if (normalizedText.charCodeAt(i) === 10) {
      lines += 1;
    }
  }
  return lines;
}

export function containsForbiddenControlChars(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (
      code === 0 ||
      (code >= 1 && code <= 8) ||
      code === 11 ||
      code === 12 ||
      (code >= 14 && code <= 31) ||
      code === 127
    ) {
      return true;
    }
  }
  return false;
}

function extractLeadingWord(line: string): string | null {
  let end = 0;
  while (end < line.length) {
    const code = line.charCodeAt(end);
    const isAsciiAlpha =
      (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
    if (!isAsciiAlpha) {
      break;
    }
    end += 1;
  }
  if (end === 0 || end >= line.length) {
    return null;
  }
  const separator = line.charCodeAt(end);
  if (separator !== 32 && separator !== 9) {
    return null;
  }
  return line.slice(0, end).toUpperCase();
}

function getYamlKeyAtColumnZero(line: string): string | null {
  if (line.length === 0) {
    return null;
  }
  const firstCode = line.charCodeAt(0);
  if (firstCode === 32 || firstCode === 9 || firstCode === 35) {
    return null;
  }

  const colonIdx = line.indexOf(":");
  if (colonIdx <= 0 || colonIdx > 40) {
    return null;
  }

  const afterColon = line.charCodeAt(colonIdx + 1);
  if (
    colonIdx + 1 < line.length &&
    afterColon !== 32 &&
    afterColon !== 9
  ) {
    return null;
  }

  let rawKey = line.slice(0, colonIdx).trim();
  if (
    (rawKey.startsWith('"') && rawKey.endsWith('"')) ||
    (rawKey.startsWith("'") && rawKey.endsWith("'"))
  ) {
    rawKey = rawKey.slice(1, -1);
  }
  return rawKey.length > 0 ? rawKey : null;
}

function getTrimmedYamlKey(trimmedLine: string): string | null {
  let candidate = trimmedLine;
  if (candidate.startsWith("- ")) {
    candidate = candidate.slice(2).trimStart();
  }
  const colonIdx = candidate.indexOf(":");
  if (colonIdx <= 0 || colonIdx > 40) {
    return null;
  }
  const afterColon = candidate.charCodeAt(colonIdx + 1);
  if (
    colonIdx + 1 < candidate.length &&
    afterColon !== 32 &&
    afterColon !== 9
  ) {
    return null;
  }
  const key = candidate.slice(0, colonIdx).trim();
  return key.length > 0 ? key : null;
}

/**
 * Linear-time, ReDoS-safe format detector for GitHub Actions, Azure Pipelines,
 * and Dockerfiles. Inspects bounded lines without nested-quantifier regexes.
 */
export function detectPipelineTarget(
  normalizedContent: string,
): FormatDetectionResult {
  const scores: Record<PipelineTarget, number> = {
    "github-actions": 0,
    "azure-pipelines": 0,
    dockerfile: 0,
  };
  const signals: Record<PipelineTarget, Set<string>> = {
    "github-actions": new Set<string>(),
    "azure-pipelines": new Set<string>(),
    dockerfile: new Set<string>(),
  };

  const addSignal = (
    target: PipelineTarget,
    signal: string,
    weight: number,
  ): void => {
    if (!signals[target].has(signal)) {
      signals[target].add(signal);
      scores[target] += weight;
    }
  };

  const lines = normalizedContent.split("\n");
  const inspectionLimit = Math.min(lines.length, MAX_PAYLOAD_LINES);

  for (let i = 0; i < inspectionLimit; i += 1) {
    const rawLine = lines[i] ?? "";
    const trimmed = rawLine.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      continue;
    }

    // 1. Dockerfile instruction detection (column-0 instruction followed by whitespace)
    if (rawLine.charCodeAt(0) !== 32 && rawLine.charCodeAt(0) !== 9) {
      const instruction = extractLeadingWord(rawLine);
      if (instruction === "FROM") {
        addSignal("dockerfile", "FROM", 5);
      } else if (
        instruction !== null &&
        DOCKERFILE_SECONDARY_INSTRUCTIONS.has(instruction)
      ) {
        addSignal("dockerfile", instruction, 2);
      }
    }

    // 2. Top-level YAML key detection
    const topKey = getYamlKeyAtColumnZero(rawLine);
    if (topKey !== null) {
      switch (topKey) {
        case "on":
          addSignal("github-actions", "on:", 4);
          break;
        case "permissions":
          addSignal("github-actions", "permissions:", 3);
          break;
        case "concurrency":
          addSignal("github-actions", "concurrency:", 2);
          break;
        case "jobs":
          addSignal("github-actions", "jobs:", 2);
          addSignal("azure-pipelines", "jobs:", 1);
          break;
        case "trigger":
          addSignal("azure-pipelines", "trigger:", 4);
          break;
        case "pr":
          addSignal("azure-pipelines", "pr:", 3);
          break;
        case "pool":
          addSignal("azure-pipelines", "pool:", 4);
          break;
        case "stages":
          addSignal("azure-pipelines", "stages:", 3);
          break;
        case "resources":
          addSignal("azure-pipelines", "resources:", 2);
          break;
        case "variables":
          addSignal("azure-pipelines", "variables:", 1);
          break;
        default:
          break;
      }
    }

    // 3. Nested YAML keys (linear substring / colon check)
    const nestedKey = getTrimmedYamlKey(trimmed);
    if (nestedKey !== null) {
      switch (nestedKey) {
        case "runs-on":
          addSignal("github-actions", "runs-on:", 4);
          break;
        case "uses":
          addSignal("github-actions", "uses:", 3);
          break;
        case "permissions":
          addSignal("github-actions", "permissions:", 2);
          break;
        case "vmImage":
          addSignal("azure-pipelines", "vmImage:", 4);
          break;
        case "task":
          addSignal("azure-pipelines", "task:", 4);
          break;
        case "checkout":
          addSignal("azure-pipelines", "checkout:", 3);
          break;
        case "displayName":
          addSignal("azure-pipelines", "displayName:", 2);
          break;
        case "script":
        case "pwsh":
        case "bash":
          addSignal("azure-pipelines", `${nestedKey}:`, 2);
          break;
        default:
          break;
      }
    }

    // 4. Expression markers (simple linear indexOf checks)
    if (trimmed.includes("${{")) {
      addSignal("github-actions", "${{ ... }}", 3);
    }
    if (
      trimmed.includes("$(Build.") ||
      trimmed.includes("$(System.") ||
      trimmed.includes("$(Agent.") ||
      trimmed.includes("$(Pipeline.")
    ) {
      addSignal("azure-pipelines", "$(AzureVar)", 3);
    }
  }

  const ranked = [...PIPELINE_TARGETS].sort((a, b) => scores[b] - scores[a]);
  const best = ranked[0];
  const second = ranked[1];

  if (best === undefined) {
    return { target: null, confidence: "none", signals: [] };
  }

  const bestScore = scores[best];
  const secondScore = second !== undefined ? scores[second] : 0;

  if (bestScore < 3 || bestScore === secondScore) {
    return { target: null, confidence: "none", signals: [] };
  }

  return {
    target: best,
    confidence: bestScore >= 5 ? "high" : "medium",
    signals: [...signals[best]],
  };
}

export function guardPipelineInput(input: unknown): InputGuardResult {
  const parsed = pipelineInputSchema.safeParse(input);
  if (!parsed.success) {
    return {
      ok: false,
      code: "INVALID_INPUT",
      message:
        "Entrada inválida: se esperaba texto de pipeline y un objetivo opcional válido.",
      byteSize: 0,
      lineCount: 0,
    };
  }

  const rawContent = parsed.data.content;
  const rawByteSize = getUtf8ByteLength(rawContent);

  if (rawByteSize > MAX_PAYLOAD_BYTES) {
    return {
      ok: false,
      code: "PAYLOAD_TOO_LARGE",
      message: `El archivo excede el límite máximo permitido de ${MAX_PAYLOAD_BYTES} bytes (64 KB).`,
      byteSize: rawByteSize,
      lineCount: 0,
    };
  }

  if (containsForbiddenControlChars(rawContent)) {
    return {
      ok: false,
      code: "BINARY_OR_CONTROL_CHARS",
      message:
        "La entrada contiene bytes nulos o caracteres de control binarios no permitidos.",
      byteSize: rawByteSize,
      lineCount: 0,
    };
  }

  const normalizedContent = normalizeNewlines(rawContent);
  const byteSize = getUtf8ByteLength(normalizedContent);
  const lineCount = countLines(normalizedContent);

  if (normalizedContent.trim().length === 0) {
    return {
      ok: false,
      code: "EMPTY_INPUT",
      message:
        "El contenido está vacío. Pega un YAML de CI/CD, un Dockerfile o carga una plantilla de ejemplo.",
      byteSize,
      lineCount: 0,
    };
  }

  if (byteSize > MAX_PAYLOAD_BYTES) {
    return {
      ok: false,
      code: "PAYLOAD_TOO_LARGE",
      message: `El archivo excede el límite máximo permitido de ${MAX_PAYLOAD_BYTES} bytes (64 KB).`,
      byteSize,
      lineCount,
    };
  }

  if (lineCount > MAX_PAYLOAD_LINES) {
    return {
      ok: false,
      code: "TOO_MANY_LINES",
      message: `El archivo supera el límite máximo permitido de ${MAX_PAYLOAD_LINES} líneas (${lineCount} líneas recibidas).`,
      byteSize,
      lineCount,
    };
  }

  const detection = detectPipelineTarget(normalizedContent);
  const resolvedTarget = parsed.data.target ?? detection.target;

  return {
    ok: true,
    content: normalizedContent,
    byteSize,
    lineCount,
    detectedTarget: detection.target,
    detectionConfidence: detection.confidence,
    detectionSignals: detection.signals,
    target: resolvedTarget,
  };
}
