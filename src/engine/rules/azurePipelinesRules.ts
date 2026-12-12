import type { Finding } from "../../shared/pipelineTypes";
import {
  createFinding,
  findWordIndex,
  getIndentation,
  hasHighConfidenceSecretLiteral,
  hasRemotePipeExecution,
  isDynamicSecretReference,
  isSensitiveKeyName,
  isYamlBlockScalar,
  redactAssignmentSnippet,
  stripInlineComment,
  unquote,
} from "./ruleHelpers";

const UNTRUSTED_AZP_VARIABLES: readonly string[] = [
  "$(build.sourceversionmessage)",
  "$(system.pullrequest.sourcebranch)",
  "$(build.requestedfor)",
  "$(build.requestedforemail)",
  "$(build.sourcebranchname)",
  "$(system.pullrequest.sourcerepositoryuri)",
];

const UNSAFE_AZP_VM_IMAGES: readonly string[] = [
  "ubuntu-latest",
  "windows-latest",
  "macos-latest",
  "ubuntu-18.04",
  "ubuntu-20.04",
  "vs2017-win2016",
  "windows-2019",
  "macos-11",
  "macos-12",
];

const MUTABLE_BRANCH_SUFFIXES: readonly string[] = [
  "@main",
  "@master",
  "@develop",
  "@dev",
];

function findUntrustedAzpVariable(line: string): string | null {
  const lower = line.toLowerCase();
  for (const variable of UNTRUSTED_AZP_VARIABLES) {
    if (lower.includes(variable)) {
      return variable;
    }
  }
  return null;
}

function hasPowerShellIex(line: string): boolean {
  const lower = line.toLowerCase();
  if (lower.includes("invoke-expression")) {
    return true;
  }
  if (findWordIndex(lower, "iex") !== -1) {
    return true;
  }
  return false;
}

function isEchoingSensitiveAzpVariable(line: string): boolean {
  const lower = line.toLowerCase();
  const printsOutput =
    findWordIndex(lower, "echo") !== -1 ||
    findWordIndex(lower, "write-host") !== -1 ||
    findWordIndex(lower, "write-output") !== -1 ||
    findWordIndex(lower, "printf") !== -1;

  if (!printsOutput) {
    return false;
  }

  let cursor = 0;
  while (cursor < line.length) {
    const start = line.indexOf("$(", cursor);
    if (start === -1) {
      return false;
    }
    const end = line.indexOf(")", start + 2);
    if (end === -1) {
      return false;
    }
    const varName = line.slice(start + 2, end).trim();
    if (isSensitiveKeyName(varName)) {
      return true;
    }
    cursor = end + 1;
  }

  return false;
}

function parseKeyValue(
  trimmedLine: string,
): { key: string; value: string; isListItem: boolean } | null {
  let candidate = trimmedLine;
  let isListItem = false;
  if (candidate.startsWith("- ")) {
    isListItem = true;
    candidate = candidate.slice(2).trimStart();
  }
  const colonIdx = candidate.indexOf(":");
  if (colonIdx <= 0 || colonIdx > 60) {
    return null;
  }
  const nextChar = candidate.charCodeAt(colonIdx + 1);
  if (colonIdx + 1 < candidate.length && nextChar !== 32 && nextChar !== 9) {
    return null;
  }
  const rawKey = unquote(candidate.slice(0, colonIdx).trim());
  if (rawKey.length === 0) {
    return null;
  }
  return {
    key: rawKey,
    value: candidate.slice(colonIdx + 1).trim(),
    isListItem,
  };
}

export function runAzurePipelinesRules(
  normalizedContent: string,
): readonly Finding[] {
  const lines = normalizedContent.split("\n");
  const findings: Finding[] = [];

  let firstContentLine = 1;
  let firstContentSnippet = "";

  let hasPool = false;
  let hasTimeoutInMinutes = false;
  let firstJobLine: number | null = null;
  let firstJobSnippet = "";

  let inScriptBlock = false;
  let scriptBlockBaseIndent = -1;

  let inVariablesBlock = false;
  let variablesBaseIndent = -1;
  let pendingVarListName: string | null = null;

  let inResourcesBlock = false;
  let resourcesBaseIndent = -1;

  // Track `checkout: self` blocks to verify `persistCredentials: false`
  let checkoutSelfLine: number | null = null;
  let checkoutSelfSnippet = "";
  let checkoutSelfIndent = -1;
  let checkoutSelfHasPersistFalse = false;
  let checkoutSelfFlaggedExplicitTrue = false;

  const finalizeCheckoutCheck = (): void => {
    if (
      checkoutSelfLine !== null &&
      !checkoutSelfHasPersistFalse &&
      !checkoutSelfFlaggedExplicitTrue
    ) {
      findings.push(
        createFinding({
          ruleId: "AZP-001",
          severity: "high",
          title: "checkout: self sin deshabilitar persistCredentials",
          line: checkoutSelfLine,
          snippet: checkoutSelfSnippet,
          owaspCicd: "CICD-SEC-2",
          cwe: "CWE-522",
          message:
            "El paso `checkout: self` no establece explícitamente `persistCredentials: false`, pudiendo dejar el token OAuth disponible en la configuración de Git.",
          remediation:
            "Agrega `persistCredentials: false` debajo de `- checkout: self` para impedir reutilización del token en pasos posteriores.",
        }),
      );
    }
    checkoutSelfLine = null;
    checkoutSelfSnippet = "";
    checkoutSelfIndent = -1;
    checkoutSelfHasPersistFalse = false;
    checkoutSelfFlaggedExplicitTrue = false;
  };

  const inspectScriptLine = (
    rawLine: string,
    cleaned: string,
    lineNumber: number,
  ): void => {
    const untrustedVar = findUntrustedAzpVariable(rawLine);
    if (untrustedVar !== null) {
      findings.push(
        createFinding({
          ruleId: "AZP-002",
          severity: "critical",
          title: "Inyección de comandos con variable de build/PR no confiable",
          line: lineNumber,
          snippet: rawLine,
          owaspCicd: "CICD-SEC-4",
          cwe: "CWE-78",
          message: `La variable \`${untrustedVar}\` puede contener caracteres de control de shell suministrados por un commit o PR externo y se expande antes de ejecutar el script.`,
          remediation:
            "Mapea la variable a través del bloque `env:` del paso y consúmela citada (`\"$VAR\"`) en lugar de interpolarla directamente con `$(...)`.",
        }),
      );
    }

    if (isEchoingSensitiveAzpVariable(rawLine)) {
      findings.push(
        createFinding({
          ruleId: "AZP-003",
          severity: "critical",
          title: "Exposición de secreto en logs de script",
          line: lineNumber,
          snippet: rawLine,
          owaspCicd: "CICD-SEC-6",
          cwe: "CWE-798",
          message:
            "Se imprime una variable sensible en stdout (`echo` / `Write-Host`), arriesgando filtración de secretos o PATs en los logs del pipeline.",
          remediation:
            "Elimina la impresión de variables sensibles y marca las credenciales como variables secretas en Library / Azure Key Vault.",
        }),
      );
    }

    if (hasRemotePipeExecution(cleaned) || hasPowerShellIex(cleaned)) {
      findings.push(
        createFinding({
          ruleId: "AZP-004",
          severity: "high",
          title: "Descarga y ejecución remota sin verificación (curl/wget | sh o iex)",
          line: lineNumber,
          snippet: rawLine,
          owaspCicd: "CICD-SEC-3",
          cwe: "CWE-829",
          message:
            "Ejecutar código descargado directamente vía `curl | sh`, `wget | bash` o `Invoke-Expression`/`iex` abre un vector crítico de compromiso de la cadena de suministro.",
          remediation:
            "Usa tareas oficiales versionadas, contenedores con tag/digest fijo o verifica el checksum SHA-256 antes de ejecutar cualquier binario.",
        }),
      );
    }
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNumber = i + 1;
    const rawLine = lines[i] ?? "";
    const cleaned = stripInlineComment(rawLine);
    const trimmed = cleaned.trim();

    if (trimmed.length === 0) {
      continue;
    }

    if (firstContentSnippet.length === 0) {
      firstContentLine = lineNumber;
      firstContentSnippet = rawLine;
    }

    const indent = getIndentation(rawLine);

    if (inScriptBlock && indent <= scriptBlockBaseIndent) {
      inScriptBlock = false;
      scriptBlockBaseIndent = -1;
    }

    if (inScriptBlock) {
      inspectScriptLine(rawLine, cleaned, lineNumber);
      continue;
    }

    if (inVariablesBlock && indent <= variablesBaseIndent) {
      inVariablesBlock = false;
      variablesBaseIndent = -1;
      pendingVarListName = null;
    }

    if (inResourcesBlock && indent <= resourcesBaseIndent) {
      inResourcesBlock = false;
      resourcesBaseIndent = -1;
    }

    if (checkoutSelfLine !== null && indent <= checkoutSelfIndent) {
      finalizeCheckoutCheck();
    }

    const kv = parseKeyValue(trimmed);
    if (kv === null) {
      continue;
    }

    if (kv.key === "pool") {
      hasPool = true;
    }

    if (kv.key === "timeoutInMinutes") {
      hasTimeoutInMinutes = true;
    }

    if (firstJobLine === null && (kv.key === "job" || kv.key === "deployment")) {
      firstJobLine = lineNumber;
      firstJobSnippet = rawLine;
    }

    // AZP-001: checkout: self & persistCredentials
    if (kv.key === "checkout" && unquote(kv.value).toLowerCase() === "self") {
      finalizeCheckoutCheck();
      checkoutSelfLine = lineNumber;
      checkoutSelfSnippet = rawLine;
      checkoutSelfIndent = indent;
      continue;
    }

    if (kv.key === "persistCredentials") {
      const normalizedBool = unquote(kv.value).toLowerCase();
      if (normalizedBool === "true") {
        if (checkoutSelfLine !== null) {
          checkoutSelfFlaggedExplicitTrue = true;
        }
        findings.push(
          createFinding({
            ruleId: "AZP-001",
            severity: "high",
            title: "persistCredentials: true expone el token OAuth en el agente",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-2",
            cwe: "CWE-522",
            message:
              "`persistCredentials: true` deja las credenciales de acceso al repositorio almacenadas en `.git/config` durante toda la ejecución del job.",
            remediation:
              "Configura `persistCredentials: false` en el paso `- checkout: self`.",
          }),
        );
      } else if (normalizedBool === "false" && checkoutSelfLine !== null) {
        checkoutSelfHasPersistFalse = true;
      }
      continue;
    }

    // AZP-007: vmImage floating/obsolete check
    if (kv.key === "vmImage" && kv.value.length > 0) {
      hasPool = true;
      const imageValue = unquote(kv.value).toLowerCase();
      const unsafeImage = UNSAFE_AZP_VM_IMAGES.find(
        (candidate) => imageValue === candidate,
      );
      if (unsafeImage !== undefined) {
        findings.push(
          createFinding({
            ruleId: "AZP-007",
            severity: "medium",
            title: "Imagen de agente flotante u obsoleta en pool.vmImage",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-1",
            cwe: "CWE-269",
            message: `La imagen \`${unquote(kv.value)}\` es flotante u obsoleta, lo que introduce cambios inesperados en el entorno de ejecución.`,
            remediation:
              "Fija una imagen estable y soportada explícitamente, como `vmImage: 'ubuntu-24.04'`.",
          }),
        );
      }
      continue;
    }

    // AZP-006: continueOnError: true
    if (
      kv.key === "continueOnError" &&
      unquote(kv.value).toLowerCase() === "true"
    ) {
      findings.push(
        createFinding({
          ruleId: "AZP-006",
          severity: "medium",
          title: "continueOnError: true permite ignorar fallos de seguridad o validación",
          line: lineNumber,
          snippet: rawLine,
          owaspCicd: "CICD-SEC-4",
          cwe: "CWE-754",
          message:
            "`continueOnError: true` provoca que el pipeline continúe incluso si un paso de verificación o control de seguridad falla.",
          remediation:
            "Elimina `continueOnError: true` o cámbialo a `false` para que los gates de seguridad bloqueen el despliegue al detectar fallos.",
        }),
      );
      continue;
    }

    // AZP-003: variables: section plaintext secret detection
    if (kv.key === "variables" && kv.value.length === 0) {
      inVariablesBlock = true;
      variablesBaseIndent = indent;
      pendingVarListName = null;
      continue;
    }

    if (inVariablesBlock) {
      if (kv.key === "name" && kv.isListItem) {
        pendingVarListName = unquote(kv.value);
      } else if (kv.key === "value" && pendingVarListName !== null) {
        if (
          (isSensitiveKeyName(pendingVarListName) &&
            !isDynamicSecretReference(kv.value)) ||
          hasHighConfidenceSecretLiteral(kv.value)
        ) {
          findings.push(
            createFinding({
              ruleId: "AZP-003",
              severity: "critical",
              title: "Secreto o credencial en texto plano en variables",
              line: lineNumber,
              snippet: redactAssignmentSnippet(rawLine, ":"),
              owaspCicd: "CICD-SEC-6",
              cwe: "CWE-798",
              message: `La variable \`${pendingVarListName}\` define un valor sensible en texto plano dentro del archivo YAML.`,
              remediation:
                "Mueve la credencial a un Variable Group protegido o a Azure Key Vault enlazado al pipeline.",
            }),
          );
        }
        pendingVarListName = null;
      } else if (kv.key !== "group" && kv.key !== "template" && kv.key !== "readonly") {
        if (
          (isSensitiveKeyName(kv.key) && !isDynamicSecretReference(kv.value)) ||
          hasHighConfidenceSecretLiteral(kv.value)
        ) {
          findings.push(
            createFinding({
              ruleId: "AZP-003",
              severity: "critical",
              title: "Secreto o credencial en texto plano en variables",
              line: lineNumber,
              snippet: redactAssignmentSnippet(rawLine, ":"),
              owaspCicd: "CICD-SEC-6",
              cwe: "CWE-798",
              message: `La variable \`${kv.key}\` contiene un secreto literal en el YAML del pipeline.`,
              remediation:
                "Revoca la credencial, guárdala como variable secreta en Azure DevOps Library o Azure Key Vault y nunca la incluyas en el repositorio.",
            }),
          );
        }
      }
      continue;
    }

    // AZP-005: resources: repositories mutable branch refs & template mutable refs
    if (kv.key === "resources" && kv.value.length === 0) {
      inResourcesBlock = true;
      resourcesBaseIndent = indent;
      continue;
    }

    if (kv.key === "template" && kv.value.length > 0) {
      const templateVal = unquote(kv.value).toLowerCase();
      const matchedSuffix = MUTABLE_BRANCH_SUFFIXES.find((suffix) =>
        templateVal.endsWith(suffix),
      );
      if (matchedSuffix !== undefined || templateVal.includes("@refs/heads/")) {
        findings.push(
          createFinding({
            ruleId: "AZP-005",
            severity: "high",
            title: "Template externo referenciado en una rama mutable",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-3",
            cwe: "CWE-829",
            message: `El template \`${unquote(kv.value)}\` apunta a una rama mutable, exponiendo el pipeline a modificaciones no revisadas.`,
            remediation:
              "Declara el repositorio en `resources.repositories` fijado a un tag inmutable (`refs/tags/vX.Y.Z`) o a un commit SHA específico.",
          }),
        );
      }
      continue;
    }

    if (inResourcesBlock && kv.key === "ref" && kv.value.length > 0) {
      const refVal = unquote(kv.value).toLowerCase();
      const isMutableBranch =
        refVal === "main" ||
        refVal === "master" ||
        refVal === "develop" ||
        refVal === "dev" ||
        refVal.startsWith("refs/heads/");
      if (isMutableBranch) {
        findings.push(
          createFinding({
            ruleId: "AZP-005",
            severity: "high",
            title: "Repositorio de recursos apuntando a rama mutable",
            line: lineNumber,
            snippet: rawLine,
            owaspCicd: "CICD-SEC-3",
            cwe: "CWE-829",
            message: `La referencia \`${unquote(kv.value)}\` apunta a una rama mutable en lugar de un tag inmutable o commit SHA.`,
            remediation:
              "Fija `ref:` a un tag firmado/inmutable (por ejemplo, `refs/tags/v1.4.0`) o a un commit SHA completo.",
          }),
        );
      }
      continue;
    }

    // Script / bash / pwsh step inspection (AZP-002, AZP-003, AZP-004)
    if (kv.key === "script" || kv.key === "bash" || kv.key === "pwsh") {
      if (isYamlBlockScalar(kv.value) || kv.value.length === 0) {
        inScriptBlock = true;
        scriptBlockBaseIndent = indent;
      } else {
        inspectScriptLine(rawLine, cleaned, lineNumber);
      }
    }
  }

  finalizeCheckoutCheck();

  // AZP-006: Missing timeoutInMinutes
  if (!hasTimeoutInMinutes) {
    findings.push(
      createFinding({
        ruleId: "AZP-006",
        severity: "medium",
        title: "Ausencia de timeoutInMinutes en el pipeline",
        line: firstJobLine ?? firstContentLine,
        snippet: firstJobSnippet.length > 0 ? firstJobSnippet : firstContentSnippet,
        owaspCicd: "CICD-SEC-4",
        cwe: "CWE-754",
        message:
          "El pipeline no define `timeoutInMinutes`, permitiendo que jobs bloqueados consuman agentes por tiempo prolongado.",
        remediation:
          "Configura `timeoutInMinutes: 15` (o el límite apropiado para tu flujo) en cada job.",
      }),
    );
  }

  // AZP-007: Missing explicit pool:
  if (!hasPool) {
    findings.push(
      createFinding({
        ruleId: "AZP-007",
        severity: "medium",
        title: "Ausencia de bloque pool explícito",
        line: firstContentLine,
        snippet: firstContentSnippet,
        owaspCicd: "CICD-SEC-1",
        cwe: "CWE-269",
        message:
          "No se declaró un bloque `pool:` explícito, delegando la selección del agente al valor por defecto de la organización.",
        remediation:
          "Define explícitamente `pool: { vmImage: 'ubuntu-24.04' }` o un pool dedicado con controles de aprobación.",
      }),
    );
  }

  return findings;
}
