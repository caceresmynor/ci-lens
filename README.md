# ci-lens

Estudio interactivo *Shift-Left* de pipelines CI/CD seguros por diseño (**Constructor + Auditor estático**) para **GitHub Actions**, **Azure Pipelines YAML** y **Dockerfiles**, desplegado en **Cloudflare Workers** (Static Assets + Hono) con **cero dependencias de red saliente** y política estricta **Zero PII / Zero-Code-Retention**.

> **Estado actual:** Fase 3 (`v0.3.0`) — Motor determinístico de 22 reglas OWASP Top 10 CI/CD + CWE, Constructor interactivo endurecido con descarga directa, parches `diff` accionables línea por línea para las 22 reglas y exportación segura con 0 dependencias en **SARIF 2.1.0**, **Markdown**, **JSON**, **CSV (anti-CWE-1236)** y **PDF**. La telemetría agregada Zero-PII en Cloudflare D1 y el panel de Pulso comunitario llegan en Fase 4.

---

## Arquitectura

Todo el análisis estático, la generación de parches `diff`, la construcción de pipelines y la exportación de reportes se ejecutan íntegramente en memoria con TypeScript puro (0 ms de red), sin enviar jamás el YAML o `Dockerfile` del usuario a servidores externos ni almacenarlo en bases de datos o cachés.

```mermaid
flowchart TD
    User["Desarrollador / Equipo DevSecOps"] -->|"YAML / Dockerfile (solo en memoria)"| UI["SPA React + Vite + Tailwind CSS"]

    subgraph Browser["Navegador (Ejecución local, cero persistencia)"]
        UI --> Guard["src/engine/inputGuard.ts\nZod + Máx. 64 KB / 1500 líneas\nDetector de formato"]
        Guard --> Auditor["src/engine/auditor.ts\n22 reglas lineales O(n)\n+ scoring.ts (0–100 / A+–F)"]
        Auditor --> Patches["src/engine/patches.ts\nParches unified diff (22 reglas)"]
        Auditor --> Exporters["src/utils/exporters.ts\nSARIF 2.1.0 · MD · JSON · CSV (anti-CWE-1236) · PDF"]
        UI --> Builder["src/engine/builder.ts\nConstructor Shift-Left\n(2 plataformas × 4 stacks × 7 gates)"]
        Builder -->|"Auditoría en vivo"| Auditor
        UI --> Samples["src/engine/samples.ts\n3 plantillas vulnerables"]
    end

    subgraph Edge["Cloudflare Workers (Static Assets + Hono)"]
        Assets["Static Assets + public/_headers\nCSP estricta, DENY, nosniff"]
        Worker["src/worker/index.ts (Hono)\nGET /api/health (v0.3.0)"]
        SecMW["securityHeaders middleware"]
        Worker --> SecMW
    end

    UI -->|"GET /api/health (mismo origen)"| Worker
    User -->|"HTTPS"| Assets
    Edge -.->|"BLOQUEADO por diseño\n0 llamadas salientes · 0 D1/KV"| External["Internet / Terceros"]
```

### Stack técnico

- **Frontend:** Vite + React 19 + TypeScript estricto + Tailwind CSS v4 + Lucide React
- **Edge & Empaquetado:** Cloudflare Workers (Static Assets) + Hono + `@cloudflare/vite-plugin` + Wrangler
- **Validación y pruebas:** Zod v4 + Vitest
- **Política de código:** Cero `any`, cero `@ts-ignore`, cero `@ts-expect-error`, cero `dangerouslySetInnerHTML`, cero librerías externas de exportación

---

## Exportación segura (5 formatos, 0 dependencias)

Desde la tarjeta de resultados del **Auditor** puedes exportar el reporte sin salir del navegador:

| Formato | Extensión | Uso principal | Controles de seguridad integrados |
| --- | --- | --- | --- |
| **SARIF 2.1.0** | `.sarif` | GitHub Code Scanning y Azure DevOps Advanced Security | Esquema oficial `sarif-2.1.0.json`, reglas deduplicadas con `helpUri`/tags OWASP + CWE, mapeo de `level` (`error`/`warning`/`note`) y `region.startLine`. |
| **Markdown** | `.md` | Pull Requests, Issues y Jira | Escapado estricto de pipes (`\|`), saltos de línea (`<br>`) y *code fences* (` ``` `) para evitar inyección de formato; incluye parches `diff`. |
| **JSON** | `.json` | Integración automatizada y evidencia auditable | Serialización estricta de `AuditReport` con `JSON.stringify`, sin incluir nunca el código fuente completo del usuario (**Zero-Code-Retention**). |
| **CSV (Excel)** | `.csv` | Hojas de cálculo y tableros ejecutivos | UTF-8 BOM (`\uFEFF`), escapado RFC 4180 y **protección anti-CSV Formula Injection (CWE-1236)** prefijando `'` ante `=`, `+`, `-`, `@`, `\t` o `\r` (incluso tras espacios o controles iniciales). |
| **PDF** | Impresión | Reporte ejecutivo listo para compartir | `window.print()` + hoja `@media print` en paleta clara de alto contraste, ocultando controles/editor y aplicando `break-inside: avoid` por hallazgo. |

### Integración real de `.sarif` con GitHub Code Scanning

El archivo `ci-lens-*.sarif` exportado cumple **SARIF 2.1.0** y puede subirse directamente a la pestaña **Security → Code scanning alerts** de GitHub:

```yaml
name: Upload ci-lens SARIF
on:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  upload-sarif:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4

      - name: Subir reporte SARIF de ci-lens
        uses: github/codeql-action/upload-sarif@ce28f5bb42b7a9f2c824e633a3f6ee835bab6858 # v3
        with:
          sarif_file: ci-lens-github-actions-report.sarif
          category: ci-lens
```

---

## Modelo de Puntuación

El motor parte de **`100`** puntos y aplica descuentos determinísticos por severidad (acotado al rango `0–100`):

- **Crítico (`critical`):** `-25`
- **Alto (`high`):** `-15`
- **Medio (`medium`):** `-8`
- **Bajo (`low`):** `-4`
- **Informativo (`info`):** `0`

Calificaciones: **`A+`** (`95–100`), **`A`** (`90–94`), **`B`** (`80–89`), **`C`** (`70–79`), **`D`** (`60–69`), **`F`** (`< 60`).

---

## Catálogo de Reglas Estáticas (22 reglas + 22 parches `diff`)

Todas las reglas se ejecutan línea por línea en tiempo lineal $O(n)$ (libres de ReDoS), reportan la línea exacta, un extracto acotado (con redacción automática de literales secretos), un parche `diff` contextualizado (`src/engine/patches.ts`) y una recomendación de remediación accionable.

### GitHub Actions (`src/engine/rules/githubActionsRules.ts`)

| Regla | Severidad | OWASP CI/CD | CWE | Descripción |
| --- | --- | --- | --- | --- |
| `GHA-001` | `critical` | `CICD-SEC-4` | `CWE-829` | Uso riesgoso de `pull_request_target` (especialmente combinado con checkout de la referencia del PR). |
| `GHA-002` | `high` | `CICD-SEC-2` | `CWE-250` | Bloque `permissions:` top-level ausente o configurado como `permissions: write-all`. |
| `GHA-003` | `high` | `CICD-SEC-3` | `CWE-829` | Acciones de terceros en `uses:` sin fijar a commit SHA completo de 40 caracteres hexadecimales (o digest `@sha256:` en `docker://`). |
| `GHA-004` | `critical` | `CICD-SEC-4` | `CWE-78` | Inyección de comandos mediante expresiones no confiables (`pull_request.title`, `issue.title`, `comment.body`, `head_ref`, etc.) interpoladas en bloques `run:`. |
| `GHA-005` | `critical` | `CICD-SEC-6` | `CWE-798` | Secretos/tokens hardcodeados en `env:` o impresión de `${{ secrets.* }}` en salida estándar (`echo`/`printf`). |
| `GHA-006` | `high` | `CICD-SEC-3` | `CWE-829` | Descarga y ejecución remota sin verificación (`curl ... \| sh`, `wget ... \| bash`). |
| `GHA-007` | `medium` | `CICD-SEC-7` | `CWE-400` | Ausencia de `timeout-minutes` en la definición de un job. |
| `GHA-008` | `medium` | `CICD-SEC-7` | `CWE-250` | Uso de runners `self-hosted` sin garantía de aislamiento efímero o etiquetas de runner flotantes/obsoletas (`ubuntu-latest`, etc.). |

### Azure Pipelines YAML (`src/engine/rules/azurePipelinesRules.ts`)

| Regla | Severidad | OWASP CI/CD | CWE | Descripción |
| --- | --- | --- | --- | --- |
| `AZP-001` | `high` | `CICD-SEC-2` | `CWE-522` | `persistCredentials: true` o paso `checkout: self` sin deshabilitar explícitamente `persistCredentials: false`. |
| `AZP-002` | `critical` | `CICD-SEC-4` | `CWE-78` | Inyección de comandos al interpolar variables no confiables (`Build.SourceVersionMessage`, `System.PullRequest.SourceBranch`, `Build.RequestedFor`) en `script:`, `bash:` o `pwsh:`. |
| `AZP-003` | `critical` | `CICD-SEC-6` | `CWE-798` | Secretos, PATs o contraseñas en texto plano en `variables:` o impresos en scripts (`echo` / `Write-Host`). |
| `AZP-004` | `high` | `CICD-SEC-3` | `CWE-829` | Descarga y ejecución directa sin verificación (`curl \| sh`, `wget \| bash`, `Invoke-Expression` / `iex`). |
| `AZP-005` | `high` | `CICD-SEC-3` | `CWE-829` | Templates o repositorios en `resources.repositories` apuntando a ramas mutables (`@main`, `@master`, `@develop`, `refs/heads/...`) en lugar de tags inmutables o SHA. |
| `AZP-006` | `medium` | `CICD-SEC-4` | `CWE-754` | Uso de `continueOnError: true` en pasos o ausencia de `timeoutInMinutes` en el pipeline. |
| `AZP-007` | `medium` | `CICD-SEC-1` | `CWE-269` | Ausencia de `pool:` explícito o uso de imágenes `vmImage` flotantes/obsoletas (`ubuntu-latest`, `windows-2019`, etc.). |

### Dockerfile (`src/engine/rules/dockerfileRules.ts`)

| Regla | Severidad | OWASP CI/CD | CWE | Descripción |
| --- | --- | --- | --- | --- |
| `DOC-001` | `high` | `CICD-SEC-3` | `CWE-1104` | Instrucción `FROM` con etiqueta `:latest` o sin versión/digest fijado (excluye `scratch` y aliases de etapas previas). |
| `DOC-002` | `high` | `CICD-SEC-7` | `CWE-250` | Etapa final ejecutándose como `root` (sin `USER` no privilegiado o `USER root` / `USER 0`). |
| `DOC-003` | `critical` | `CICD-SEC-6` | `CWE-798` | Secretos o credenciales embebidos en instrucciones `ENV` o `ARG` (`PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, `PRIVATE_KEY`). |
| `DOC-004` | `high` | `CICD-SEC-3` | `CWE-829` | Uso de `ADD` con URL remota (`http://`, `https://`, `ftp://`) en lugar de `COPY` o descarga verificada por checksum. |
| `DOC-005` | `high` | `CICD-SEC-3` | `CWE-829` | Ejecución remota `curl \| sh` / `wget \| bash` o instalación/uso de `sudo` dentro de `RUN`. |
| `DOC-006` | `medium` | `CICD-SEC-7` | `CWE-732` | Permisos excesivos (`chmod 777` / `a+rwx`) en `RUN` o exposición de puertos administrativos sensibles (`EXPOSE 22` / `23`). |
| `DOC-007` | `low` | `CICD-SEC-7` | `CWE-693` | Ausencia de instrucción `HEALTHCHECK` válida en la etapa final. |

---

## Threat Model

| Amenaza | Superficie afectada | Impacto potencial | Mitigación implementada |
| --- | --- | --- | --- |
| **XSS en preview / export** | Renderizado de código YAML/Dockerfile, extractos `snippet`, parches `diff` y exportaciones | Ejecución de JavaScript arbitrario en el origen de la app | Cero `dangerouslySetInnerHTML` en todo el proyecto; renderizado declarativo de texto en React; CSP estricta (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'`) en `public/_headers` y middleware `/api/*`. |
| **CSV Formula Injection (`CWE-1236`)** | Exportación `.csv` consumida en Microsoft Excel / LibreOffice Calc / Google Sheets con celdas derivadas de YAML/Dockerfile no confiable | Ejecución de fórmulas o comandos DDE (`=cmd\|' /C calc'!A0`, `+1+1`, `-2+3`, `@SUM(...)`, `\t=1+1`, espacios previos a `=`) al abrir el archivo | `sanitizeCsvCell()` en `src/utils/exporters.ts` inspecciona tanto el primer carácter como el primer carácter no-espacio/no-control en tiempo lineal y prefija comilla simple (`'`) ante cualquier `=`, `+`, `-`, `@`, `\t` o `\r`, combinado con UTF-8 BOM y escapado RFC 4180. |
| **SARIF / Markdown Injection** | Exportación `.sarif` y `.md` con fragmentos no confiables | Corrupción de alertas Code Scanning o ruptura de tablas/bloques de código Markdown | Serialización SARIF 2.1.0 estricta mediante objetos tipados y `JSON.stringify`; escapado obligatorio de `\|`, `\`, saltos de línea y triple *backtick* en `exportToMarkdown()`. |
| **ReDoS en reglas regex sobre YAML malicioso** | Detector de formato y motor de 22 reglas estáticas | Congelamiento del hilo del navegador o agotamiento de CPU en Worker | Corte previo en `inputGuard.ts`; prohibición de regex con cuantificadores anidados o *backtracking* catastrófico; evaluación lineal $O(n)$ con entradas acotadas. |
| **Abuso por tamaño de payload (DoS)** | Editor del cliente y motor estático | Consumo excesivo de memoria/CPU | Validación Zod estricta en `src/engine/inputGuard.ts`: máximo **64 KB (`65 536` bytes UTF-8)** y **1500 líneas**, rechazo de payloads vacíos, bytes nulos (`\u0000`) y caracteres binarios de control; colapsado visual de snippets > 160 caracteres. |
| **Filtración o retención de código del usuario (Zero-Code-Retention / Zero PII)** | Red, logs, exportaciones JSON o bindings de Cloudflare | Exposición de secretos internos, topología CI/CD o PII del usuario | Ningún YAML o `Dockerfile` se envía a terceros ni se guarda en disco, `localStorage`, cookies, KV o D1. El export JSON excluye el archivo fuente completo, los secretos literales se redactan en `snippet`, cero llamadas `fetch` salientes y sin bindings de persistencia en Fase 1–3. |

---

## Estructura del proyecto

```text
ci-lens/
├── .github/workflows/ci.yml            # CI con permisos mínimos y acciones fijadas por SHA
├── public/
│   ├── _headers                        # Cabeceras defensivas estrictas para Static Assets
│   └── favicon.svg
├── src/
│   ├── shared/
│   │   └── pipelineTypes.ts            # Contratos tipados (targets, stacks, gates, findings, OWASP, reportes)
│   ├── engine/
│   │   ├── rules/
│   │   │   ├── ruleHelpers.ts          # Utilidades lineales anti-ReDoS y redacción de secretos
│   │   │   ├── githubActionsRules.ts   # 8 reglas (GHA-001 a GHA-008)
│   │   │   ├── azurePipelinesRules.ts  # 7 reglas (AZP-001 a AZP-007)
│   │   │   └── dockerfileRules.ts      # 7 reglas (DOC-001 a DOC-007)
│   │   ├── inputGuard.ts               # Guardia Zod (64 KB / 1500 líneas), normalización y detector de formato
│   │   ├── scoring.ts                  # Puntaje determinístico 0–100 y calificación A+–F
│   │   ├── auditor.ts                  # Orquestador estático en memoria
│   │   ├── patches.ts                  # Generador de parches unified diff para las 22 reglas
│   │   ├── builder.ts                  # Constructor endurecido (GitHub Actions & Azure Pipelines)
│   │   ├── samples.ts                  # 3 plantillas vulnerables precargadas
│   │   └── *.test.ts                   # Suites Vitest (inputGuard, samples, auditor, builder, patches)
│   ├── utils/
│   │   ├── exporters.ts                # Exportadores 0-deps (SARIF 2.1.0, MD, JSON, CSV anti-CWE-1236)
│   │   └── exporters.test.ts
│   ├── components/
│   │   ├── ScoreCard.tsx               # Tarjeta de puntaje, OWASP CI/CD y barra de exportación (5 formatos)
│   │   ├── FindingsList.tsx            # Hallazgos filtrables, snippets colapsables y parches diff
│   │   └── BuilderPanel.tsx            # Constructor interactivo, auditoría en vivo y descarga directa
│   ├── worker/
│   │   ├── middleware/
│   │   │   └── securityHeaders.ts      # Cabeceras defensivas para /api/*
│   │   ├── index.ts                    # API Hono mínima (GET /api/health v0.3.0)
│   │   └── index.test.ts
│   ├── App.tsx                         # Shell móvil-primero (Auditor + Constructor + Print PDF)
│   ├── index.css                       # Tailwind v4 + hoja ejecutiva @media print
│   └── main.tsx
├── AGENTS.md                           # Reglas de ingeniería y seguridad Shift-Left
├── vite.config.ts
├── vitest.config.ts
└── wrangler.jsonc                      # Configuración Cloudflare Workers + Static Assets
```

---

## Desarrollo local y verificación

Requisitos: **Node.js 22+** y **npm 10+**.

```bash
# Instalar dependencias
npm install

# Desarrollo local (Vite + Cloudflare Workers runtime)
npm run dev

# Puertas de calidad obligatorias
npm run typecheck
npm test
npm run build
npm audit --audit-level=high
npx wrangler deploy --dry-run
```

---

## Hoja de ruta

- **Fase 1 (`v0.1.0` — completada):** Base del proyecto, contratos tipados, guardia defensiva de entrada (`64 KB` / `1500` líneas), plantillas vulnerables precargadas, `/api/health`, UI base móvil-primero y CI endurecido.
- **Fase 2 (`v0.2.0` — completada):** Motor determinístico de 22 reglas OWASP Top 10 CI/CD + CWE con puntuación (`0–100`, `A+`–`F`) y Constructor interactivo en vivo (GitHub Actions + Azure Pipelines × 4 stacks × 7 *security gates*).
- **Fase 3 (`v0.3.0` — actual):** Parches `diff` accionables línea por línea para las 22 reglas, descarga directa desde el Constructor y exportación segura con 0 dependencias en SARIF 2.1.0, Markdown, JSON, CSV anti-CWE-1236 y PDF (`@media print`).
- **Fase 4:** Telemetría agregada estrictamente anónima Zero-PII en Cloudflare D1 y panel de **Pulso comunitario** (sujetos a gobernanza estricta en `AGENTS.md`).
