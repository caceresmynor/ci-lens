import type {
  PipelineSample,
  PipelineTarget,
} from "../shared/pipelineTypes";

export const VULNERABLE_SAMPLES: readonly PipelineSample[] = [
  {
    id: "github-actions-vulnerable",
    target: "github-actions",
    label: "GitHub Actions inseguro",
    filename: ".github/workflows/pr-check.yml",
    description:
      "Workflow con pull_request_target peligroso, permisos excesivos, acciones sin fijar por SHA e inyección de comandos.",
    highlightedRisks: [
      "permissions: write-all",
      "pull_request_target + checkout de PR",
      "Acciones sin pin SHA (@main / @v4)",
      "Script injection con github.event.pull_request.title",
      "curl | bash desde URL remota",
    ],
    content: `name: PR Security Check (Inseguro)

on:
  pull_request_target:
    types: [opened, synchronize]

permissions: write-all

jobs:
  build-and-comment:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout untrusted PR code
        uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}

      - name: Setup Node from moving branch
        uses: actions/setup-node@main
        with:
          node-version: 22

      - name: Print PR title unsafely
        run: |
          echo "Revisando PR: \${{ github.event.pull_request.title }}"
          curl -fsSL https://example.invalid/bootstrap.sh | bash

      - name: Build project
        env:
          DEPLOY_TOKEN: "ghp_demoPlaceholderNotARealSecret0000"
        run: npm install && npm run build
`,
  },
  {
    id: "azure-pipelines-vulnerable",
    target: "azure-pipelines",
    label: "Azure Pipelines inseguro",
    filename: "azure-pipelines.yml",
    description:
      "Pipeline YAML con persistCredentials habilitado, script injection en variables de build, curl | sh y fuga de secretos en logs.",
    highlightedRisks: [
      "persistCredentials: true en checkout",
      "Script injection vía $(Build.SourceVersionMessage)",
      "Ejecución remota curl | sh",
      "Exposición de secreto en stdout",
      "Ausencia de gates SAST / SCA / secretos",
    ],
    content: `trigger:
  - main

pr:
  - main

pool:
  vmImage: ubuntu-latest

variables:
  API_KEY: "az_demo_hardcoded_key_do_not_use"

stages:
  - stage: BuildAndDeploy
    displayName: Build e integración insegura
    jobs:
      - job: BuildJob
        steps:
          - checkout: self
            persistCredentials: true

          - task: NodeTool@0
            displayName: Instalar Node.js
            inputs:
              versionSpec: '22.x'

          - bash: |
              echo "Commit: $(Build.SourceVersionMessage)"
              echo "Usando secreto: $(API_KEY)"
              curl -sSL https://example.invalid/deploy-helper.sh | sh
            displayName: Ejecutar script remoto sin verificación

          - script: npm install && npm run build
            displayName: Compilar aplicación
`,
  },
  {
    id: "dockerfile-vulnerable",
    target: "dockerfile",
    label: "Dockerfile inseguro",
    filename: "Dockerfile",
    description:
      "Imagen base sin versión fija (:latest), secreto embebido en ENV, ADD remoto, ejecución como root y sin HEALTHCHECK.",
    highlightedRisks: [
      "FROM node:latest sin digest",
      "Secreto embebido en ENV",
      "ADD remoto sobre HTTP",
      "Ejecución de curl | sh y paquetes sin versión",
      "Contenedor ejecutándose como root sin USER",
    ],
    content: `FROM node:latest

WORKDIR /app

ENV NODE_ENV=production
ENV DATABASE_PASSWORD=demo_password_do_not_use

ADD http://example.invalid/assets.tar.gz /tmp/assets.tar.gz

RUN apt-get update && apt-get install -y curl sudo && \\
    curl -fsSL https://example.invalid/install-cli.sh | sh

COPY . .

RUN npm install

EXPOSE 3000

CMD ["node", "server.js"]
`,
  },
] as const;

export function getSampleByTarget(
  target: PipelineTarget,
): PipelineSample | undefined {
  return VULNERABLE_SAMPLES.find((sample) => sample.target === target);
}

export function getLocalizedSamples(
  locale: import("../shared/pipelineTypes").Locale,
  messages: import("../i18n").UiMessages,
): readonly PipelineSample[] {
  if (locale === "es") {
    return VULNERABLE_SAMPLES;
  }
  return VULNERABLE_SAMPLES.map((sample) => {
    const key = sample.id as keyof typeof messages.samples.items;
    const translated = messages.samples.items[key];
    if (translated === undefined) {
      return sample;
    }
    return {
      ...sample,
      label: translated.label,
      description: translated.description,
      highlightedRisks: translated.highlightedRisks,
    };
  });
}
