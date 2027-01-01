import type {
  BuilderPlatform,
  BuilderStack,
  FindingSeverity,
  Locale,
  PipelineTarget,
  SecurityGateKey,
} from "../shared/pipelineTypes";

export interface StackTranslation {
  readonly name: string;
  readonly detail: string;
}

export interface GateTranslation {
  readonly label: string;
  readonly detail: string;
}

export interface SampleTranslation {
  readonly label: string;
  readonly description: string;
  readonly highlightedRisks: readonly string[];
}

export interface UiMessages {
  readonly documentTitle: string;
  readonly printExecutiveHeader: string;
  readonly header: {
    readonly languageGroupLabel: string;
    readonly switchToEs: string;
    readonly switchToEn: string;
    readonly healthOnline: string;
    readonly healthOnlineShort: string;
    readonly healthChecking: string;
    readonly healthCheckingShort: string;
    readonly healthOffline: string;
    readonly healthOfflineShort: string;
  };
  readonly hero: {
    readonly zeroPiiBadge: string;
    readonly rulesBadge: string;
    readonly limitsBadge: string;
    readonly title: string;
    readonly subtitlePrefix: string;
    readonly subtitleConjunction: string;
    readonly subtitleSuffix: string;
  };
  readonly nav: {
    readonly modesAriaLabel: string;
    readonly sectionsAriaLabel: string;
    readonly auditorTab: string;
    readonly builderTab: string;
  };
  readonly targets: Readonly<Record<PipelineTarget, string>>;
  readonly platforms: Readonly<Record<BuilderPlatform, string>>;
  readonly severities: Readonly<Record<FindingSeverity, string>>;
  readonly samples: {
    readonly sectionTitle: string;
    readonly clearEditor: string;
    readonly items: Readonly<
      Record<
        | "github-actions-vulnerable"
        | "azure-pipelines-vulnerable"
        | "dockerfile-vulnerable",
        SampleTranslation
      >
    >;
  };
  readonly auditor: {
    readonly editorLabel: string;
    readonly detectedPrefix: string;
    readonly targetPrefix: string;
    readonly unrecognizedFormat: string;
    readonly linesUnit: string;
    readonly placeholder: string;
    readonly platformLabel: string;
    readonly autoDetectOption: string;
    readonly auditButton: string;
    readonly blockedByGuardTitle: string;
    readonly auditFailedTitle: string;
    readonly unrecognizedFormatMessage: string;
    readonly idleTitle: string;
    readonly idleDescriptionBefore: string;
    readonly idleDescriptionAfter: string;
  };
  readonly inputGuard: {
    readonly invalidInput: string;
    readonly payloadTooLarge: (maxBytes: number) => string;
    readonly binaryOrControlChars: string;
    readonly emptyInput: string;
    readonly tooManyLines: (maxLines: number, receivedLines: number) => string;
  };
  readonly scoreCard: {
    readonly gradeAriaLabel: (grade: string) => string;
    readonly findingSingular: string;
    readonly findingPlural: string;
    readonly linesAnalyzed: (count: number) => string;
    readonly engineLabel: (version: string) => string;
    readonly progressAriaLabel: string;
    readonly owaspActivatedTitle: string;
    readonly cleanReportMessage: (targetName: string) => string;
    readonly exportReportLabel: string;
    readonly sarifTitle: string;
    readonly markdownTitle: string;
    readonly jsonTitle: string;
    readonly csvTitle: string;
    readonly pdfTitle: string;
  };
  readonly findingsList: {
    readonly heading: (count: number) => string;
    readonly filterAriaLabel: string;
    readonly filterAll: string;
    readonly emptyFilterMessage: string;
    readonly lineLabel: (line: number) => string;
    readonly showFullSnippet: string;
    readonly hideFullSnippet: string;
    readonly remediationPrefix: string;
    readonly viewSuggestedPatch: string;
    readonly copyPatch: string;
    readonly copied: string;
  };
  readonly builder: {
    readonly step1Platform: string;
    readonly step2Stack: string;
    readonly step3Gates: (enabled: number, total: number) => string;
    readonly openRiskBadge: string;
    readonly liveAuditTitle: string;
    readonly liveAuditClean: string;
    readonly liveAuditRisks: (count: number) => string;
    readonly moreFindings: (count: number) => string;
    readonly copyYaml: string;
    readonly copied: string;
    readonly downloadFile: string;
    readonly downloadFileTitle: (filename: string) => string;
    readonly openInAuditor: string;
    readonly stacks: Readonly<Record<BuilderStack, StackTranslation>>;
    readonly gates: Readonly<Record<SecurityGateKey, GateTranslation>>;
    readonly yamlComments: {
      readonly generatedByGha: (stackName: string) => string;
      readonly workflowNameGha: (stackName: string) => string;
      readonly leastPrivilegeComment: string;
      readonly leastPrivilegeDisabledWarning: string;
      readonly buildJobName: (stackName: string) => string;
      readonly checkoutStep: string;
      readonly sarifPermissionComment: string;
      readonly gitleaksStep: string;
      readonly trivyStep: string;
      readonly opengrepStep: string;
      readonly uploadSarifStep: string;
      readonly generateSbomStep: string;
      readonly uploadSbomStep: string;
      readonly setupNodeStep: string;
      readonly verifyNodeStep: string;
      readonly verifyNodeAzpStep: string;
      readonly setupPythonStep: string;
      readonly verifyPythonStep: string;
      readonly verifyPythonAzpStep: string;
      readonly setupDotnetStep: string;
      readonly verifyDotnetStep: string;
      readonly verifyDotnetAzpStep: string;
      readonly setupBuildxStep: string;
      readonly setupTerraformStep: string;
      readonly verifyDockerTfStep: string;
      readonly verifyDockerTfAzpStep: string;
      readonly generatedByAzp: (stackName: string) => string;
      readonly stageDisplayAzp: (stackName: string) => string;
      readonly jobDisplayAzp: string;
      readonly uploadSarifAzpStep: string;
      readonly generateSbomSyftStep: string;
    };
  };
  readonly telemetry: {
    readonly sectionTitle: string;
    readonly badgeLabel: string;
    readonly recordedAudits: string;
    readonly generatedPipelines: string;
    readonly globalAverage: string;
    readonly platformBreakdown: string;
    readonly topDetectedRules: string;
    readonly noRulesYet: string;
    readonly detectionSingular: string;
    readonly detectionPlural: string;
  };
  readonly exporters: {
    readonly sarifRemediationLabel: string;
    readonly mdTitle: string;
    readonly mdPlatform: string;
    readonly mdScore: string;
    readonly mdGrade: string;
    readonly mdSummary: string;
    readonly mdLinesAnalyzed: (lines: number, bytes: number) => string;
    readonly mdEngineNote: string;
    readonly mdResultHeading: string;
    readonly mdCleanResult: string;
    readonly mdFindingsHeading: string;
    readonly mdTableHeaders: readonly [
      string,
      string,
      string,
      string,
      string,
      string,
      string,
    ];
    readonly mdPatchesHeading: string;
    readonly mdLineLabel: string;
    readonly mdSeverityLabel: string;
    readonly mdDetailLabel: string;
    readonly mdRemediationLabel: string;
    readonly csvHeaders: readonly [
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
    ];
  };
  readonly footer: {
    readonly runtimeStack: string;
    readonly privacyTagline: string;
    readonly telemetryActive: string;
    readonly telemetryInactive: string;
    readonly ecosystemLabel: string;
    readonly ecosystemNavAriaLabel: string;
    readonly hubLabel: string;
    readonly hubAriaLabel: string;
    readonly headerLensAriaLabel: string;
    readonly certSimAriaLabel: string;
    readonly githubRepoLabel: string;
    readonly githubAriaLabel: string;
  };
}

export const UI_DICTIONARIES: Readonly<Record<Locale, UiMessages>> = {
  es: {
    documentTitle:
      "ci-lens — Estudio Shift-Left de Seguridad CI/CD",
    printExecutiveHeader:
      "Reporte ejecutivo Shift-Left CI/CD · Zero-Code-Retention",
    header: {
      languageGroupLabel: "Selector de idioma",
      switchToEs: "Cambiar a Español",
      switchToEn: "Cambiar a Inglés",
      healthOnline: "/api/health ok",
      healthOnlineShort: "API ok",
      healthChecking: "Verificando API",
      healthCheckingShort: "API…",
      healthOffline: "/api/health sin conexión",
      healthOfflineShort: "Offline",
    },
    hero: {
      zeroPiiBadge: "Zero PII · Zero-Code-Retention",
      rulesBadge: "22 reglas OWASP CI/CD + CWE",
      limitsBadge: "0 llamadas salientes · 64 KB / 1500 líneas",
      title: "Estudio Shift-Left de pipelines CI/CD seguros por diseño",
      subtitlePrefix:
        "Audita con reglas determinísticas y construye pipelines endurecidos para ",
      subtitleConjunction: " y ",
      subtitleSuffix: " íntegramente en memoria.",
    },
    nav: {
      modesAriaLabel: "Modos de ci-lens",
      sectionsAriaLabel: "Secciones principales",
      auditorTab: "Auditor",
      builderTab: "Constructor",
    },
    targets: {
      "github-actions": "GitHub Actions",
      "azure-pipelines": "Azure Pipelines",
      dockerfile: "Dockerfile",
    },
    platforms: {
      "github-actions": "GitHub Actions",
      "azure-pipelines": "Azure Pipelines",
    },
    severities: {
      critical: "Crítico",
      high: "Alto",
      medium: "Medio",
      low: "Bajo",
      info: "Info",
    },
    samples: {
      sectionTitle: "Plantillas vulnerables (1 clic y audita)",
      clearEditor: "Limpiar editor",
      items: {
        "github-actions-vulnerable": {
          label: "GitHub Actions inseguro",
          description:
            "Workflow con pull_request_target peligroso, permisos excesivos, acciones sin fijar por SHA e inyección de comandos.",
          highlightedRisks: [
            "permissions: write-all",
            "pull_request_target + checkout de PR",
            "Acciones sin pin SHA (@main / @v4)",
            "Script injection con github.event.pull_request.title",
            "curl | bash desde URL remota",
          ],
        },
        "azure-pipelines-vulnerable": {
          label: "Azure Pipelines inseguro",
          description:
            "Pipeline YAML con persistCredentials habilitado, script injection en variables de build, curl | sh y fuga de secretos en logs.",
          highlightedRisks: [
            "persistCredentials: true en checkout",
            "Script injection vía $(Build.SourceVersionMessage)",
            "Ejecución remota curl | sh",
            "Exposición de secreto en stdout",
            "Ausencia de gates SAST / SCA / secretos",
          ],
        },
        "dockerfile-vulnerable": {
          label: "Dockerfile inseguro",
          description:
            "Imagen base sin versión fija (:latest), secreto embebido en ENV, ADD remoto, ejecución como root y sin HEALTHCHECK.",
          highlightedRisks: [
            "FROM node:latest sin digest",
            "Secreto embebido en ENV",
            "ADD remoto sobre HTTP",
            "Ejecución de curl | sh y paquetes sin versión",
            "Contenedor ejecutándose como root sin USER",
          ],
        },
      },
    },
    auditor: {
      editorLabel: "Editor de pipeline / Dockerfile",
      detectedPrefix: "Detectado",
      targetPrefix: "Objetivo",
      unrecognizedFormat: "Formato no reconocido",
      linesUnit: "líneas",
      placeholder:
        "Pega aquí tu workflow de GitHub Actions (.yml), tu azure-pipelines.yml o tu Dockerfile — o selecciona una plantilla vulnerable arriba...",
      platformLabel: "Plataforma:",
      autoDetectOption: "Auto-detectar",
      auditButton: "Auditar en memoria",
      blockedByGuardTitle: "Entrada bloqueada por la guardia defensiva",
      auditFailedTitle: "No se pudo ejecutar la auditoría",
      unrecognizedFormatMessage:
        "No se pudo detectar automáticamente si el archivo es GitHub Actions, Azure Pipelines o Dockerfile. Selecciona la plataforma manualmente para auditarlo.",
      idleTitle: "Listo para auditar en memoria (0 ms de red)",
      idleDescriptionBefore:
        "Carga una de las 3 plantillas vulnerables o pega tu propio pipeline y presiona ",
      idleDescriptionAfter:
        " para evaluar 22 reglas OWASP Top 10 CI/CD + CWE.",
    },
    inputGuard: {
      invalidInput:
        "Entrada inválida: se esperaba texto de pipeline y un objetivo opcional válido.",
      payloadTooLarge: (maxBytes) =>
        `El archivo excede el límite máximo permitido de ${maxBytes} bytes (64 KB).`,
      binaryOrControlChars:
        "La entrada contiene bytes nulos o caracteres de control binarios no permitidos.",
      emptyInput:
        "El contenido está vacío. Pega un YAML de CI/CD, un Dockerfile o carga una plantilla de ejemplo.",
      tooManyLines: (maxLines, receivedLines) =>
        `El archivo supera el límite máximo permitido de ${maxLines} líneas (${receivedLines} líneas recibidas).`,
    },
    scoreCard: {
      gradeAriaLabel: (grade) => `Calificación ${grade}`,
      findingSingular: "hallazgo",
      findingPlural: "hallazgos",
      linesAnalyzed: (count) => `${count} líneas analizadas`,
      engineLabel: (version) => `motor v${version}`,
      progressAriaLabel: "Puntaje de seguridad CI/CD",
      owaspActivatedTitle: "Categorías OWASP Top 10 CI/CD activadas",
      cleanReportMessage: (targetName) =>
        `Sin hallazgos detectados. La configuración cumple las reglas estáticas de endurecimiento para ${targetName}.`,
      exportReportLabel: "Exportar reporte",
      sarifTitle:
        "SARIF 2.1.0 para GitHub Code Scanning o Azure DevOps Advanced Security",
      markdownTitle: "Informe Markdown listo para Pull Requests o Jira",
      jsonTitle: "Reporte estructurado JSON sin código fuente del usuario",
      csvTitle:
        "CSV compatible con Excel con protección anti-Formula Injection (CWE-1236)",
      pdfTitle: "Abrir vista ejecutiva de impresión para guardar como PDF",
    },
    findingsList: {
      heading: (count) => `Hallazgos detectados (${count})`,
      filterAriaLabel: "Filtrar hallazgos por severidad",
      filterAll: "Todos",
      emptyFilterMessage: "No hay hallazgos con la severidad seleccionada.",
      lineLabel: (line) => `Línea ${line}`,
      showFullSnippet: "Ver completo",
      hideFullSnippet: "Ocultar",
      remediationPrefix: "Remediación: ",
      viewSuggestedPatch: "Ver parche sugerido (diff)",
      copyPatch: "Copiar parche",
      copied: "Copiado",
    },
    builder: {
      step1Platform: "1. Plataforma",
      step2Stack: "2. Stack",
      step3Gates: (enabled, total) => `3. Security Gates (${enabled}/${total})`,
      openRiskBadge: "Riesgo abierto",
      liveAuditTitle: "Auditoría en vivo del YAML generado",
      liveAuditClean: "Pipeline endurecido — 0 hallazgos de seguridad.",
      liveAuditRisks: (count) =>
        `${count} ${count === 1 ? "riesgo abierto" : "riesgos abiertos"} al desactivar controles base.`,
      moreFindings: (count) => `+${count} más`,
      copyYaml: "Copiar YAML",
      copied: "Copiado",
      downloadFile: "Descargar archivo",
      downloadFileTitle: (filename) => `Descargar ${filename}`,
      openInAuditor: "Abrir en Auditor",
      stacks: {
        node: {
          name: "Node.js / TS",
          detail: "npm ci, typecheck, pruebas, build y npm audit",
        },
        python: {
          name: "Python",
          detail: "pip bloqueado por hashes y pruebas con pytest",
        },
        dotnet: {
          name: ".NET",
          detail: "dotnet restore --locked-mode, build Release y test",
        },
        "docker-terraform": {
          name: "Docker / Terraform",
          detail: "terraform fmt/validate y build de imagen aislada",
        },
      },
      gates: {
        leastPrivilege: {
          label: "Least Privilege",
          detail: "Permisos mínimos (contents: read / persistCredentials: false)",
        },
        pinActions: {
          label: "Pin por SHA / versión",
          detail: "Acciones fijadas a SHA-40, runners estables y timeouts",
        },
        gitleaks: {
          label: "Gitleaks",
          detail: "Detección temprana de secretos en el historial del repo",
        },
        trivy: {
          label: "Trivy",
          detail: "Escaneo SCA de dependencias, contenedores e IaC",
        },
        opengrep: {
          label: "Opengrep",
          detail: "Análisis SAST determinista sobre el código fuente",
        },
        sarifUpload: {
          label: "SARIF Upload",
          detail: "Publicación de hallazgos en Code Scanning / artefactos",
        },
        sbom: {
          label: "SBOM",
          detail: "Generación de inventario CycloneDX JSON",
        },
      },
      yamlComments: {
        generatedByGha: (stackName) =>
          `# Generado por ci-lens — Pipeline Shift-Left para ${stackName}`,
        workflowNameGha: (stackName) => `name: CI Seguridad — ${stackName}`,
        leastPrivilegeComment: "# Principio de mínimo privilegio por defecto",
        leastPrivilegeDisabledWarning:
          "# ADVERTENCIA: leastPrivilege desactivado — permisos excesivos abiertos",
        buildJobName: (stackName) => `    name: Build y pruebas (${stackName})`,
        checkoutStep: "Checkout del repositorio",
        sarifPermissionComment:
          "      # Requerido únicamente para publicar SARIF en GitHub Code Scanning",
        gitleaksStep: "Detección de secretos (Gitleaks)",
        trivyStep: "Escaneo SCA / IaC (Trivy)",
        opengrepStep: "Análisis SAST determinista (Opengrep)",
        uploadSarifStep: "Publicar resultados SARIF en Code Scanning",
        generateSbomStep: "Generar SBOM (CycloneDX JSON)",
        uploadSbomStep: "Publicar artefacto SBOM",
        setupNodeStep: "Configurar Node.js 22",
        verifyNodeStep: "Instalar dependencias bloqueadas y verificar",
        verifyNodeAzpStep:
          "Instalar dependencias bloqueadas, probar y auditar",
        setupPythonStep: "Configurar Python 3.12",
        verifyPythonStep: "Instalar dependencias y ejecutar pruebas",
        verifyPythonAzpStep: "Instalar dependencias y ejecutar pytest",
        setupDotnetStep: "Configurar .NET 8 SDK",
        verifyDotnetStep: "Restaurar (locked-mode), compilar y probar",
        verifyDotnetAzpStep: "Restaurar, compilar y probar .NET",
        setupBuildxStep: "Configurar Docker Buildx",
        setupTerraformStep: "Configurar Terraform",
        verifyDockerTfStep:
          "Validar Terraform y construir imagen (sin push)",
        verifyDockerTfAzpStep:
          "Validar Terraform y compilar imagen Docker",
        generatedByAzp: (stackName) =>
          `# Generado por ci-lens — Azure Pipeline Shift-Left para ${stackName}`,
        stageDisplayAzp: (stackName) =>
          `    displayName: 'Build y Seguridad (${stackName})'`,
        jobDisplayAzp:
          "        displayName: 'Compilación y controles Shift-Left'",
        uploadSarifAzpStep:
          "Publicar artefactos SARIF (CodeAnalysisLogs)",
        generateSbomSyftStep: "Generar SBOM CycloneDX (Syft)",
      },
    },
    telemetry: {
      sectionTitle: "Pulso comunitario",
      badgeLabel: "Zero-PII · D1 agregado",
      recordedAudits: "Auditorías registradas",
      generatedPipelines: "Pipelines generados",
      globalAverage: "Promedio global (auditorías)",
      platformBreakdown: "Desglose por plataforma",
      topDetectedRules: "Top reglas más detectadas",
      noRulesYet: "Sin reglas disparadas registradas todavía.",
      detectionSingular: "detección",
      detectionPlural: "detecciones",
    },
    exporters: {
      sarifRemediationLabel: "Remediación",
      mdTitle: "# Reporte de Auditoría Shift-Left — ci-lens",
      mdPlatform: "Plataforma",
      mdScore: "Puntaje",
      mdGrade: "Calificación",
      mdSummary: "Resumen",
      mdLinesAnalyzed: (lines, bytes) =>
        `- **Líneas analizadas:** ${lines} (${bytes} bytes UTF-8)`,
      mdEngineNote: "análisis estático local, Zero-Code-Retention",
      mdResultHeading: "## Resultado",
      mdCleanResult:
        "Sin hallazgos de seguridad detectados. La configuración cumple las reglas estáticas de endurecimiento.",
      mdFindingsHeading: "## Hallazgos detectados",
      mdTableHeaders: [
        "Regla",
        "Severidad",
        "Línea",
        "OWASP CI/CD",
        "CWE",
        "Hallazgo",
        "Extracto",
      ],
      mdPatchesHeading: "## Parches sugeridos (`diff`)",
      mdLineLabel: "Línea",
      mdSeverityLabel: "Severidad",
      mdDetailLabel: "Detalle",
      mdRemediationLabel: "Remediación",
      csvHeaders: [
        "regla",
        "severidad",
        "linea",
        "owaspCicd",
        "cwe",
        "titulo",
        "extracto",
        "mensaje",
        "remediacion",
      ],
    },
    footer: {
      runtimeStack: "Cloudflare Workers + Hono + Vite",
      privacyTagline: "Zero PII · Zero-Code-Retention",
      telemetryActive: "Telemetría D1 activa",
      telemetryInactive: "Telemetría D1 inactiva",
      ecosystemLabel: "Suite DevSecOps · Open-Source",
      ecosystemNavAriaLabel: "Enlaces de la suite y portafolio",
      hubLabel: "Mynor Cáceres · Hub",
      hubAriaLabel:
        "Mynor Cáceres · Hub — Portafolio y Hub personal (se abre en una nueva pestaña)",
      headerLensAriaLabel:
        "header-lens — Auditor de cabeceras HTTP de seguridad (se abre en una nueva pestaña)",
      certSimAriaLabel:
        "cert-sim — Simulador interactivo de certificaciones técnicas (se abre en una nueva pestaña)",
      githubRepoLabel: "GitHub",
      githubAriaLabel:
        "Repositorio de ci-lens en GitHub (se abre en una nueva pestaña)",
    },
  },
  en: {
    documentTitle:
      "ci-lens — Shift-Left CI/CD Security Studio",
    printExecutiveHeader:
      "Executive Shift-Left CI/CD Report · Zero-Code-Retention",
    header: {
      languageGroupLabel: "Language selector",
      switchToEs: "Switch to Spanish",
      switchToEn: "Switch to English",
      healthOnline: "/api/health ok",
      healthOnlineShort: "API ok",
      healthChecking: "Checking API",
      healthCheckingShort: "API…",
      healthOffline: "/api/health offline",
      healthOfflineShort: "Offline",
    },
    hero: {
      zeroPiiBadge: "Zero PII · Zero-Code-Retention",
      rulesBadge: "22 OWASP CI/CD + CWE rules",
      limitsBadge: "0 outbound calls · 64 KB / 1500 lines",
      title: "Shift-Left secure-by-design CI/CD pipeline studio",
      subtitlePrefix:
        "Audit with deterministic static rules and build hardened pipelines for ",
      subtitleConjunction: ", and ",
      subtitleSuffix: " entirely in memory.",
    },
    nav: {
      modesAriaLabel: "ci-lens modes",
      sectionsAriaLabel: "Main sections",
      auditorTab: "Auditor",
      builderTab: "Builder",
    },
    targets: {
      "github-actions": "GitHub Actions",
      "azure-pipelines": "Azure Pipelines",
      dockerfile: "Dockerfile",
    },
    platforms: {
      "github-actions": "GitHub Actions",
      "azure-pipelines": "Azure Pipelines",
    },
    severities: {
      critical: "Critical",
      high: "High",
      medium: "Medium",
      low: "Low",
      info: "Info",
    },
    samples: {
      sectionTitle: "Vulnerable templates (1-click audit)",
      clearEditor: "Clear editor",
      items: {
        "github-actions-vulnerable": {
          label: "Insecure GitHub Actions",
          description:
            "Workflow with dangerous pull_request_target, excessive permissions, unpinned actions, and command injection.",
          highlightedRisks: [
            "permissions: write-all",
            "pull_request_target + PR checkout",
            "Unpinned actions (@main / @v4)",
            "Script injection via github.event.pull_request.title",
            "Remote curl | bash execution",
          ],
        },
        "azure-pipelines-vulnerable": {
          label: "Insecure Azure Pipelines",
          description:
            "YAML pipeline with persistCredentials enabled, build-variable script injection, curl | sh, and secret leakage in logs.",
          highlightedRisks: [
            "persistCredentials: true on checkout",
            "Script injection via $(Build.SourceVersionMessage)",
            "Remote curl | sh execution",
            "Secret printed to stdout",
            "Missing SAST / SCA / secret gates",
          ],
        },
        "dockerfile-vulnerable": {
          label: "Insecure Dockerfile",
          description:
            "Unpinned base image (:latest), secret embedded in ENV, remote HTTP ADD, running as root, and missing HEALTHCHECK.",
          highlightedRisks: [
            "FROM node:latest without digest",
            "Hardcoded secret in ENV",
            "Remote HTTP ADD instruction",
            "curl | sh and unpinned packages",
            "Container running as root without USER",
          ],
        },
      },
    },
    auditor: {
      editorLabel: "Pipeline / Dockerfile editor",
      detectedPrefix: "Detected",
      targetPrefix: "Target",
      unrecognizedFormat: "Unrecognized format",
      linesUnit: "lines",
      placeholder:
        "Paste your GitHub Actions workflow (.yml), azure-pipelines.yml, or Dockerfile here — or load a vulnerable template above...",
      platformLabel: "Platform:",
      autoDetectOption: "Auto-detect",
      auditButton: "Audit in memory",
      blockedByGuardTitle: "Input blocked by defensive guard",
      auditFailedTitle: "Could not run audit",
      unrecognizedFormatMessage:
        "Could not automatically detect whether the file is GitHub Actions, Azure Pipelines, or a Dockerfile. Select the target platform manually to audit it.",
      idleTitle: "Ready to audit in memory (0 ms network)",
      idleDescriptionBefore:
        "Load one of the 3 vulnerable templates or paste your own pipeline and press ",
      idleDescriptionAfter:
        " to evaluate 22 OWASP Top 10 CI/CD + CWE rules.",
    },
    inputGuard: {
      invalidInput:
        "Invalid input: expected pipeline text and an optional valid target.",
      payloadTooLarge: (maxBytes) =>
        `File exceeds the maximum allowed limit of ${maxBytes} bytes (64 KB).`,
      binaryOrControlChars:
        "Input contains forbidden null bytes or binary control characters.",
      emptyInput:
        "Content is empty. Paste a CI/CD YAML, a Dockerfile, or load a sample template.",
      tooManyLines: (maxLines, receivedLines) =>
        `File exceeds the maximum allowed limit of ${maxLines} lines (${receivedLines} lines received).`,
    },
    scoreCard: {
      gradeAriaLabel: (grade) => `Grade ${grade}`,
      findingSingular: "finding",
      findingPlural: "findings",
      linesAnalyzed: (count) => `${count} lines analyzed`,
      engineLabel: (version) => `engine v${version}`,
      progressAriaLabel: "CI/CD security score",
      owaspActivatedTitle: "Triggered OWASP Top 10 CI/CD categories",
      cleanReportMessage: (targetName) =>
        `No findings detected. Configuration satisfies all static hardening rules for ${targetName}.`,
      exportReportLabel: "Export report",
      sarifTitle:
        "SARIF 2.1.0 for GitHub Code Scanning or Azure DevOps Advanced Security",
      markdownTitle: "Markdown report ready for Pull Requests or Jira",
      jsonTitle: "Structured JSON report without user source code",
      csvTitle:
        "Excel-compatible CSV with anti-Formula Injection protection (CWE-1236)",
      pdfTitle: "Open executive print view to save as PDF",
    },
    findingsList: {
      heading: (count) => `Detected findings (${count})`,
      filterAriaLabel: "Filter findings by severity",
      filterAll: "All",
      emptyFilterMessage: "No findings match the selected severity.",
      lineLabel: (line) => `Line ${line}`,
      showFullSnippet: "Show full",
      hideFullSnippet: "Collapse",
      remediationPrefix: "Remediation: ",
      viewSuggestedPatch: "View suggested patch (diff)",
      copyPatch: "Copy patch",
      copied: "Copied",
    },
    builder: {
      step1Platform: "1. Platform",
      step2Stack: "2. Stack",
      step3Gates: (enabled, total) => `3. Security Gates (${enabled}/${total})`,
      openRiskBadge: "Open risk",
      liveAuditTitle: "Live audit of generated YAML",
      liveAuditClean: "Hardened pipeline — 0 security findings.",
      liveAuditRisks: (count) =>
        `${count} ${count === 1 ? "open risk" : "open risks"} from disabling core controls.`,
      moreFindings: (count) => `+${count} more`,
      copyYaml: "Copy YAML",
      copied: "Copied",
      downloadFile: "Download file",
      downloadFileTitle: (filename) => `Download ${filename}`,
      openInAuditor: "Open in Auditor",
      stacks: {
        node: {
          name: "Node.js / TS",
          detail: "npm ci, typecheck, tests, build, and npm audit",
        },
        python: {
          name: "Python",
          detail: "Hash-locked pip install and pytest suite",
        },
        dotnet: {
          name: ".NET",
          detail: "dotnet restore --locked-mode, Release build, and test",
        },
        "docker-terraform": {
          name: "Docker / Terraform",
          detail: "terraform fmt/validate and isolated image build",
        },
      },
      gates: {
        leastPrivilege: {
          label: "Least Privilege",
          detail: "Minimal permissions (contents: read / persistCredentials: false)",
        },
        pinActions: {
          label: "SHA / Version Pinning",
          detail: "Actions pinned to 40-char SHA, stable runners, and timeouts",
        },
        gitleaks: {
          label: "Gitleaks",
          detail: "Early secret detection across repository history",
        },
        trivy: {
          label: "Trivy",
          detail: "SCA scanning for dependencies, containers, and IaC",
        },
        opengrep: {
          label: "Opengrep",
          detail: "Deterministic SAST analysis on source code",
        },
        sarifUpload: {
          label: "SARIF Upload",
          detail: "Publish findings to Code Scanning / build artifacts",
        },
        sbom: {
          label: "SBOM",
          detail: "Generate CycloneDX JSON software bill of materials",
        },
      },
      yamlComments: {
        generatedByGha: (stackName) =>
          `# Generated by ci-lens — Shift-Left Pipeline for ${stackName}`,
        workflowNameGha: (stackName) => `name: Security CI — ${stackName}`,
        leastPrivilegeComment: "# Default least-privilege token permissions",
        leastPrivilegeDisabledWarning:
          "# WARNING: leastPrivilege disabled — overly broad permissions granted",
        buildJobName: (stackName) => `    name: Build and test (${stackName})`,
        checkoutStep: "Checkout repository",
        sarifPermissionComment:
          "      # Required strictly to upload SARIF to GitHub Code Scanning",
        gitleaksStep: "Secret scanning (Gitleaks)",
        trivyStep: "SCA / IaC scanning (Trivy)",
        opengrepStep: "Deterministic SAST scan (Opengrep)",
        uploadSarifStep: "Upload SARIF results to Code Scanning",
        generateSbomStep: "Generate SBOM (CycloneDX JSON)",
        uploadSbomStep: "Upload SBOM artifact",
        setupNodeStep: "Set up Node.js 22",
        verifyNodeStep: "Install locked dependencies and verify",
        verifyNodeAzpStep:
          "Install locked dependencies, test, and audit",
        setupPythonStep: "Set up Python 3.12",
        verifyPythonStep: "Install dependencies and run tests",
        verifyPythonAzpStep: "Install dependencies and run pytest",
        setupDotnetStep: "Set up .NET 8 SDK",
        verifyDotnetStep: "Restore (locked-mode), build, and test",
        verifyDotnetAzpStep: "Restore, build, and test .NET",
        setupBuildxStep: "Set up Docker Buildx",
        setupTerraformStep: "Set up Terraform",
        verifyDockerTfStep:
          "Validate Terraform and build image (no push)",
        verifyDockerTfAzpStep:
          "Validate Terraform and build Docker image",
        generatedByAzp: (stackName) =>
          `# Generated by ci-lens — Shift-Left Azure Pipeline for ${stackName}`,
        stageDisplayAzp: (stackName) =>
          `    displayName: 'Build and Security (${stackName})'`,
        jobDisplayAzp:
          "        displayName: 'Build and Shift-Left Security Controls'",
        uploadSarifAzpStep:
          "Publish SARIF artifacts (CodeAnalysisLogs)",
        generateSbomSyftStep: "Generate CycloneDX SBOM (Syft)",
      },
    },
    telemetry: {
      sectionTitle: "Community Pulse",
      badgeLabel: "Zero-PII · D1 aggregate",
      recordedAudits: "Recorded audits",
      generatedPipelines: "Generated pipelines",
      globalAverage: "Global average (audits)",
      platformBreakdown: "Platform breakdown",
      topDetectedRules: "Top triggered rules",
      noRulesYet: "No triggered rules recorded yet.",
      detectionSingular: "detection",
      detectionPlural: "detections",
    },
    exporters: {
      sarifRemediationLabel: "Remediation",
      mdTitle: "# Shift-Left Security Audit Report — ci-lens",
      mdPlatform: "Platform",
      mdScore: "Score",
      mdGrade: "Grade",
      mdSummary: "Summary",
      mdLinesAnalyzed: (lines, bytes) =>
        `- **Lines analyzed:** ${lines} (${bytes} UTF-8 bytes)`,
      mdEngineNote: "local static analysis, Zero-Code-Retention",
      mdResultHeading: "## Result",
      mdCleanResult:
        "No security findings detected. Configuration satisfies all static hardening rules.",
      mdFindingsHeading: "## Detected findings",
      mdTableHeaders: [
        "Rule",
        "Severity",
        "Line",
        "OWASP CI/CD",
        "CWE",
        "Finding",
        "Snippet",
      ],
      mdPatchesHeading: "## Suggested patches (`diff`)",
      mdLineLabel: "Line",
      mdSeverityLabel: "Severity",
      mdDetailLabel: "Detail",
      mdRemediationLabel: "Remediation",
      csvHeaders: [
        "ruleId",
        "severity",
        "line",
        "owaspCicd",
        "cwe",
        "title",
        "snippet",
        "message",
        "remediation",
      ],
    },
    footer: {
      runtimeStack: "Cloudflare Workers + Hono + Vite",
      privacyTagline: "Zero PII · Zero-Code-Retention",
      telemetryActive: "D1 Telemetry active",
      telemetryInactive: "D1 Telemetry inactive",
      ecosystemLabel: "DevSecOps · Open-Source Suite",
      ecosystemNavAriaLabel: "Suite and portfolio links",
      hubLabel: "Mynor Cáceres · Hub",
      hubAriaLabel:
        "Mynor Cáceres · Hub — Portfolio and personal Hub (opens in a new tab)",
      headerLensAriaLabel:
        "header-lens — HTTP security headers auditor (opens in a new tab)",
      certSimAriaLabel:
        "cert-sim — Interactive technical certification simulator (opens in a new tab)",
      githubRepoLabel: "GitHub",
      githubAriaLabel:
        "ci-lens repository on GitHub (opens in a new tab)",
    },
  },
};
