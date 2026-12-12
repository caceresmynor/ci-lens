import {
  SECURITY_GATE_KEYS,
  type BuilderConfig,
  type BuilderPlatform,
  type BuilderStack,
  type SecurityGateKey,
  type SecurityGates,
} from "../shared/pipelineTypes";

export interface GeneratedPipeline {
  readonly filename: string;
  readonly target: BuilderPlatform;
  readonly stack: BuilderStack;
  readonly yaml: string;
  readonly activeGates: readonly SecurityGateKey[];
}

export const DEFAULT_BUILDER_GATES: SecurityGates = {
  leastPrivilege: true,
  pinActions: true,
  gitleaks: true,
  trivy: true,
  opengrep: true,
  sarifUpload: true,
  sbom: false,
};

interface ActionRef {
  readonly repo: string;
  readonly sha: string;
  readonly mutableTag: string;
}

const GHA_ACTIONS: Readonly<Record<string, ActionRef>> = {
  checkout: {
    repo: "actions/checkout",
    sha: "11d5960a326750d5838078e36cf38b85af677262",
    mutableTag: "v4",
  },
  setupNode: {
    repo: "actions/setup-node",
    sha: "49933ea5288caeca8642d1e84afbd3f7d6820020",
    mutableTag: "v4",
  },
  setupPython: {
    repo: "actions/setup-python",
    sha: "a26af69be951a213d495a4c3e4e4022e16d87065",
    mutableTag: "v5",
  },
  setupDotnet: {
    repo: "actions/setup-dotnet",
    sha: "67a3573c9a986a3f9c594539f4ab511d57bb3ece",
    mutableTag: "v4",
  },
  setupBuildx: {
    repo: "docker/setup-buildx-action",
    sha: "b5ca514318bd6ebac0fb2aedd5d36ec1b5c232a2",
    mutableTag: "v3",
  },
  setupTerraform: {
    repo: "hashicorp/setup-terraform",
    sha: "b9cd54a3c3eb9d3fbeefb0989ef113212872a765",
    mutableTag: "v3",
  },
  gitleaks: {
    repo: "gitleaks/gitleaks-action",
    sha: "ff98106e4c7b2bc287b24eaf42907196329070c7",
    mutableTag: "v2",
  },
  trivy: {
    repo: "aquasecurity/trivy-action",
    sha: "b6643a29fecd7f34b3597bc6acb0a98b03d33ff8",
    mutableTag: "0.28.0",
  },
  uploadSarif: {
    repo: "github/codeql-action/upload-sarif",
    sha: "ce28f5bb42b7a9f2c824e633a3f6ee835bab6858",
    mutableTag: "v3",
  },
  sbom: {
    repo: "anchore/sbom-action",
    sha: "78fc58e266e87a38d4194b2137a3d4e9bcaf7ca1",
    mutableTag: "v0.17.8",
  },
  uploadArtifact: {
    repo: "actions/upload-artifact",
    sha: "ea165f8d65b6e75b540449e92b4886f43607fa02",
    mutableTag: "v4",
  },
};

function formatActionRef(key: keyof typeof GHA_ACTIONS, pinActions: boolean): string {
  const action = GHA_ACTIONS[key];
  if (action === undefined) {
    return "";
  }
  if (pinActions) {
    return `${action.repo}@${action.sha} # ${action.mutableTag}`;
  }
  return `${action.repo}@${action.mutableTag}`;
}

function getStackDisplayName(stack: BuilderStack): string {
  switch (stack) {
    case "node":
      return "Node.js / TypeScript";
    case "python":
      return "Python";
    case "dotnet":
      return ".NET / C#";
    case "docker-terraform":
      return "Docker / Terraform";
  }
}

function buildGhaStackSteps(stack: BuilderStack, pinActions: boolean): string[] {
  switch (stack) {
    case "node":
      return [
        "      - name: Configurar Node.js 22",
        `        uses: ${formatActionRef("setupNode", pinActions)}`,
        "        with:",
        "          node-version: 22",
        "          cache: npm",
        "",
        "      - name: Instalar dependencias bloqueadas y verificar",
        "        run: |",
        "          npm ci",
        "          npm run typecheck",
        "          npm test",
        "          npm run build",
        "          npm audit --audit-level=high",
      ];
    case "python":
      return [
        "      - name: Configurar Python 3.12",
        `        uses: ${formatActionRef("setupPython", pinActions)}`,
        "        with:",
        "          python-version: '3.12'",
        "          cache: pip",
        "",
        "      - name: Instalar dependencias y ejecutar pruebas",
        "        run: |",
        "          python -m pip install --require-hashes -r requirements.lock || python -m pip install -r requirements.txt",
        "          pytest -q",
      ];
    case "dotnet":
      return [
        "      - name: Configurar .NET 8 SDK",
        `        uses: ${formatActionRef("setupDotnet", pinActions)}`,
        "        with:",
        "          dotnet-version: '8.0.x'",
        "",
        "      - name: Restaurar (locked-mode), compilar y probar",
        "        run: |",
        "          dotnet restore --locked-mode",
        "          dotnet build --configuration Release --no-restore",
        "          dotnet test --configuration Release --no-build --verbosity minimal",
      ];
    case "docker-terraform":
      return [
        "      - name: Configurar Docker Buildx",
        `        uses: ${formatActionRef("setupBuildx", pinActions)}`,
        "",
        "      - name: Configurar Terraform",
        `        uses: ${formatActionRef("setupTerraform", pinActions)}`,
        "        with:",
        "          terraform_version: '1.10.5'",
        "",
        "      - name: Validar Terraform y construir imagen (sin push)",
        "        run: |",
        "          terraform fmt -check -recursive",
        "          terraform init -backend=false",
        "          terraform validate",
        "          docker build --pull --no-cache -t app-ci:local .",
      ];
  }
}

function buildGitHubActionsYaml(config: BuilderConfig): string {
  const { stack, gates } = config;
  const runner = gates.pinActions ? "ubuntu-24.04" : "ubuntu-latest";
  const hasSecurityJob =
    gates.gitleaks ||
    gates.trivy ||
    gates.opengrep ||
    gates.sarifUpload ||
    gates.sbom;

  const lines: string[] = [
    `# Generado por ci-lens — Pipeline Shift-Left para ${getStackDisplayName(stack)}`,
    `name: CI Seguridad — ${getStackDisplayName(stack)}`,
    "",
    "on:",
    "  push:",
    "    branches: [main]",
    "  pull_request:",
    "    branches: [main]",
    "",
  ];

  if (gates.leastPrivilege) {
    lines.push(
      "# Principio de mínimo privilegio por defecto",
      "permissions:",
      "  contents: read",
      "",
    );
  } else {
    lines.push(
      "# ADVERTENCIA: leastPrivilege desactivado — permisos excesivos abiertos",
      "permissions: write-all",
      "",
    );
  }

  lines.push(
    "concurrency:",
    "  group: ci-${{ github.workflow }}-${{ github.ref }}",
    "  cancel-in-progress: true",
    "",
    "jobs:",
    "  build-and-test:",
    `    name: Build y pruebas (${getStackDisplayName(stack)})`,
    `    runs-on: ${runner}`,
    "    timeout-minutes: 15",
    "    steps:",
    "      - name: Checkout del repositorio",
    `        uses: ${formatActionRef("checkout", gates.pinActions)}`,
    "        with:",
    "          persist-credentials: false",
    "",
    ...buildGhaStackSteps(stack, gates.pinActions),
  );

  if (hasSecurityJob) {
    lines.push(
      "",
      "  security-gates:",
      "    name: Shift-Left Security Gates",
      `    runs-on: ${runner}`,
      "    timeout-minutes: 15",
    );

    if (gates.leastPrivilege) {
      lines.push("    permissions:", "      contents: read");
      if (gates.sarifUpload) {
        lines.push(
          "      # Requerido únicamente para publicar SARIF en GitHub Code Scanning",
          "      security-events: write",
        );
      }
    }

    lines.push(
      "    steps:",
      "      - name: Checkout del repositorio",
      `        uses: ${formatActionRef("checkout", gates.pinActions)}`,
      "        with:",
      "          fetch-depth: 0",
      "          persist-credentials: false",
    );

    if (gates.gitleaks) {
      lines.push(
        "",
        "      - name: Detección de secretos (Gitleaks)",
        `        uses: ${formatActionRef("gitleaks", gates.pinActions)}`,
      );
    }

    if (gates.trivy) {
      const scanType = stack === "docker-terraform" ? "config" : "fs";
      lines.push(
        "",
        "      - name: Escaneo SCA / IaC (Trivy)",
        `        uses: ${formatActionRef("trivy", gates.pinActions)}`,
        "        with:",
        `          scan-type: '${scanType}'`,
        "          scan-ref: '.'",
        "          severity: 'CRITICAL,HIGH'",
        "          exit-code: '1'",
      );
      if (gates.sarifUpload) {
        lines.push("          format: 'sarif'", "          output: 'trivy-results.sarif'");
      }
    }

    if (gates.opengrep) {
      const sarifArgs = gates.sarifUpload
        ? " --sarif --output /src/opengrep-results.sarif"
        : "";
      lines.push(
        "",
        "      - name: Análisis SAST determinista (Opengrep)",
        "        run: |",
        `          docker run --rm -v "$PWD:/src:ro" ghcr.io/opengrep/opengrep:1.0.0 opengrep scan --config auto --error${sarifArgs} /src`,
      );
    }

    if (gates.sarifUpload) {
      const sarifTarget = gates.trivy
        ? "trivy-results.sarif"
        : gates.opengrep
          ? "opengrep-results.sarif"
          : "security-results.sarif";
      lines.push(
        "",
        "      - name: Publicar resultados SARIF en Code Scanning",
        `        uses: ${formatActionRef("uploadSarif", gates.pinActions)}`,
        "        if: always()",
        "        with:",
        `          sarif_file: '${sarifTarget}'`,
      );
    }

    if (gates.sbom) {
      lines.push(
        "",
        "      - name: Generar SBOM (CycloneDX JSON)",
        `        uses: ${formatActionRef("sbom", gates.pinActions)}`,
        "        with:",
        "          format: cyclonedx-json",
        "          output-file: sbom.cdx.json",
        "",
        "      - name: Publicar artefacto SBOM",
        `        uses: ${formatActionRef("uploadArtifact", gates.pinActions)}`,
        "        with:",
        "          name: sbom-cyclonedx",
        "          path: sbom.cdx.json",
        "          retention-days: 30",
      );
    }
  }

  return `${lines.join("\n")}\n`;
}

function buildAzureStackSteps(stack: BuilderStack): string[] {
  switch (stack) {
    case "node":
      return [
        "          - task: NodeTool@0",
        "            displayName: Configurar Node.js 22",
        "            inputs:",
        "              versionSpec: '22.x'",
        "",
        "          - bash: |",
        "              set -euo pipefail",
        "              npm ci",
        "              npm run typecheck",
        "              npm test",
        "              npm run build",
        "              npm audit --audit-level=high",
        "            displayName: Instalar dependencias bloqueadas, probar y auditar",
      ];
    case "python":
      return [
        "          - task: UsePythonVersion@0",
        "            displayName: Configurar Python 3.12",
        "            inputs:",
        "              versionSpec: '3.12'",
        "",
        "          - bash: |",
        "              set -euo pipefail",
        "              python -m pip install --require-hashes -r requirements.lock || python -m pip install -r requirements.txt",
        "              pytest -q",
        "            displayName: Instalar dependencias y ejecutar pytest",
      ];
    case "dotnet":
      return [
        "          - task: UseDotNet@2",
        "            displayName: Configurar .NET 8 SDK",
        "            inputs:",
        "              packageType: sdk",
        "              version: '8.0.x'",
        "",
        "          - bash: |",
        "              set -euo pipefail",
        "              dotnet restore --locked-mode",
        "              dotnet build --configuration Release --no-restore",
        "              dotnet test --configuration Release --no-build --verbosity minimal",
        "            displayName: Restaurar, compilar y probar .NET",
      ];
    case "docker-terraform":
      return [
        "          - bash: |",
        "              set -euo pipefail",
        "              terraform fmt -check -recursive",
        "              terraform init -backend=false",
        "              terraform validate",
        "              docker build --pull --no-cache -t app-ci:local .",
        "            displayName: Validar Terraform y compilar imagen Docker",
      ];
  }
}

function buildAzurePipelinesYaml(config: BuilderConfig): string {
  const { stack, gates } = config;
  const vmImage = gates.pinActions ? "ubuntu-24.04" : "ubuntu-latest";
  const templateRef = gates.pinActions ? "refs/tags/v1.4.0" : "refs/heads/main";
  const persistCreds = gates.leastPrivilege ? "false" : "true";

  const lines: string[] = [
    `# Generado por ci-lens — Azure Pipeline Shift-Left para ${getStackDisplayName(stack)}`,
    "trigger:",
    "  branches:",
    "    include:",
    "      - main",
    "",
    "pr:",
    "  branches:",
    "    include:",
    "      - main",
    "",
    "resources:",
    "  repositories:",
    "    - repository: securityTemplates",
    "      type: git",
    "      name: SecOps/ci-security-templates",
    `      ref: ${templateRef}`,
    "",
    "pool:",
    `  vmImage: '${vmImage}'`,
    "",
    "stages:",
    "  - stage: BuildAndSecurity",
    `    displayName: 'Build y Seguridad (${getStackDisplayName(stack)})'`,
    "    jobs:",
    "      - job: ShiftLeftCI",
    "        displayName: 'Compilación y controles Shift-Left'",
  ];

  if (gates.pinActions) {
    lines.push("        timeoutInMinutes: 15");
  }

  lines.push(
    "        steps:",
    "          - checkout: self",
    `            persistCredentials: ${persistCreds}`,
    "            clean: true",
    "            fetchDepth: 0",
    "",
    ...buildAzureStackSteps(stack),
  );

  if (gates.gitleaks) {
    lines.push(
      "",
      "          - bash: |",
      "              set -euo pipefail",
      '              docker run --rm -v "$(Build.SourcesDirectory):/repo:ro" zricethezav/gitleaks:v8.21.2 detect --source /repo --no-banner',
      "            displayName: Detección de secretos (Gitleaks)",
    );
  }

  if (gates.trivy) {
    const trivyCmd =
      stack === "docker-terraform" ? "config" : "fs";
    const sarifFlag = gates.sarifUpload
      ? " --format sarif --output /out/trivy-results.sarif"
      : "";
    lines.push(
      "",
      "          - bash: |",
      "              set -euo pipefail",
      '              mkdir -p "$(Build.ArtifactStagingDirectory)/sarif"',
      `              docker run --rm -v "$(Build.SourcesDirectory):/workspace:ro" -v "$(Build.ArtifactStagingDirectory)/sarif:/out" aquasec/trivy:0.58.1 ${trivyCmd} --severity HIGH,CRITICAL --exit-code 1${sarifFlag} /workspace`,
      "            displayName: Escaneo SCA / IaC (Trivy)",
    );
  }

  if (gates.opengrep) {
    const sarifFlag = gates.sarifUpload
      ? " --sarif --output /out/opengrep-results.sarif"
      : "";
    lines.push(
      "",
      "          - bash: |",
      "              set -euo pipefail",
      '              mkdir -p "$(Build.ArtifactStagingDirectory)/sarif"',
      `              docker run --rm -v "$(Build.SourcesDirectory):/src:ro" -v "$(Build.ArtifactStagingDirectory)/sarif:/out" ghcr.io/opengrep/opengrep:1.0.0 opengrep scan --config auto --error${sarifFlag} /src`,
      "            displayName: Análisis SAST determinista (Opengrep)",
    );
  }

  if (gates.sarifUpload) {
    lines.push(
      "",
      "          - task: PublishBuildArtifacts@1",
      "            displayName: Publicar artefactos SARIF (CodeAnalysisLogs)",
      "            condition: always()",
      "            inputs:",
      "              PathtoPublish: '$(Build.ArtifactStagingDirectory)/sarif'",
      "              ArtifactName: 'CodeAnalysisLogs'",
    );
  }

  if (gates.sbom) {
    lines.push(
      "",
      "          - bash: |",
      "              set -euo pipefail",
      '              mkdir -p "$(Build.ArtifactStagingDirectory)/sbom"',
      '              docker run --rm -v "$(Build.SourcesDirectory):/src:ro" -v "$(Build.ArtifactStagingDirectory)/sbom:/out" anchore/syft:v1.18.1 dir:/src -o cyclonedx-json=/out/sbom.cdx.json',
      "            displayName: Generar SBOM CycloneDX (Syft)",
      "",
      "          - task: PublishBuildArtifacts@1",
      "            displayName: Publicar artefacto SBOM",
      "            inputs:",
      "              PathtoPublish: '$(Build.ArtifactStagingDirectory)/sbom'",
      "              ArtifactName: 'sbom-cyclonedx'",
    );
  }

  return `${lines.join("\n")}\n`;
}

export function generatePipeline(config: BuilderConfig): GeneratedPipeline {
  const activeGates = SECURITY_GATE_KEYS.filter((key) => config.gates[key]);
  const yaml =
    config.target === "github-actions"
      ? buildGitHubActionsYaml(config)
      : buildAzurePipelinesYaml(config);

  const filename =
    config.target === "github-actions"
      ? `.github/workflows/ci-${config.stack}.yml`
      : "azure-pipelines.yml";

  return {
    filename,
    target: config.target,
    stack: config.stack,
    yaml,
    activeGates,
  };
}
