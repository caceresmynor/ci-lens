import type { KnownRuleId, Locale } from "../shared/pipelineTypes";

export interface LocalizedFindingCopy {
  readonly title: string;
  readonly message: string;
  readonly remediation: string;
}

export interface RuleCopyCatalog {
  readonly "GHA-001": {
    readonly withCheckout: LocalizedFindingCopy;
    readonly triggerOnly: LocalizedFindingCopy;
  };
  readonly "GHA-002": {
    readonly writeAll: LocalizedFindingCopy;
    readonly missingTopLevel: LocalizedFindingCopy;
  };
  readonly "GHA-003": {
    readonly dockerDigest: (actionRef: string) => LocalizedFindingCopy;
    readonly commitSha: (actionRef: string, refPart: string) => LocalizedFindingCopy;
  };
  readonly "GHA-004": {
    readonly blockRun: (expr: string) => LocalizedFindingCopy;
    readonly inlineRun: (expr: string) => LocalizedFindingCopy;
  };
  readonly "GHA-005": {
    readonly echoSecretBlock: LocalizedFindingCopy;
    readonly echoSecretInline: LocalizedFindingCopy;
    readonly hardcodedEnv: (key: string) => LocalizedFindingCopy;
  };
  readonly "GHA-006": {
    readonly blockPipe: LocalizedFindingCopy;
    readonly inlinePipe: LocalizedFindingCopy;
  };
  readonly "GHA-007": {
    readonly missingTimeout: (jobName: string) => LocalizedFindingCopy;
  };
  readonly "GHA-008": {
    readonly selfHosted: LocalizedFindingCopy;
    readonly floatingRunner: (runnerLabel: string) => LocalizedFindingCopy;
  };
  readonly "AZP-001": {
    readonly missingPersistFalse: LocalizedFindingCopy;
    readonly explicitPersistTrue: LocalizedFindingCopy;
  };
  readonly "AZP-002": {
    readonly untrustedVar: (varExpr: string) => LocalizedFindingCopy;
  };
  readonly "AZP-003": {
    readonly echoSecret: LocalizedFindingCopy;
    readonly plaintextListVar: (varName: string) => LocalizedFindingCopy;
    readonly plaintextMapVar: (varName: string) => LocalizedFindingCopy;
  };
  readonly "AZP-004": {
    readonly remoteExec: LocalizedFindingCopy;
  };
  readonly "AZP-005": {
    readonly mutableTemplate: (templateRef: string) => LocalizedFindingCopy;
    readonly mutableRepoRef: (refValue: string) => LocalizedFindingCopy;
  };
  readonly "AZP-006": {
    readonly continueOnError: LocalizedFindingCopy;
    readonly missingTimeout: LocalizedFindingCopy;
  };
  readonly "AZP-007": {
    readonly floatingVmImage: (vmImage: string) => LocalizedFindingCopy;
    readonly missingPool: LocalizedFindingCopy;
  };
  readonly "DOC-001": {
    readonly unpinnedFrom: (image: string) => LocalizedFindingCopy;
  };
  readonly "DOC-002": {
    readonly missingUser: LocalizedFindingCopy;
    readonly explicitRootUser: LocalizedFindingCopy;
  };
  readonly "DOC-003": {
    readonly secretInEnvOrArg: (keyword: string, key: string) => LocalizedFindingCopy;
  };
  readonly "DOC-004": {
    readonly remoteAdd: LocalizedFindingCopy;
  };
  readonly "DOC-005": {
    readonly sudoContinuation: LocalizedFindingCopy;
    readonly pipeContinuation: LocalizedFindingCopy;
    readonly sudoInstruction: LocalizedFindingCopy;
    readonly pipeInstruction: LocalizedFindingCopy;
  };
  readonly "DOC-006": {
    readonly chmodContinuation: LocalizedFindingCopy;
    readonly chmodInstruction: LocalizedFindingCopy;
    readonly sensitivePort: (port: string) => LocalizedFindingCopy;
  };
  readonly "DOC-007": {
    readonly missingHealthcheck: LocalizedFindingCopy;
  };
}

// Compile-time guarantee that RuleCopyCatalog covers every KnownRuleId and nothing else
type AssertExactRuleCoverage<
  T extends Readonly<Record<KnownRuleId, unknown>>,
> = T;

export type VerifiedRuleCopyCatalog = AssertExactRuleCoverage<RuleCopyCatalog>;

export interface PatchCopyCatalog {
  readonly placeholders: {
    readonly dockerDigest64: string;
    readonly fullCommitSha40: string;
    readonly pinnedVersionComment: string;
    readonly immutableDigest: string;
    readonly fixedVersion: string;
    readonly expectedSha256: string;
    readonly ghaSecretComment: string;
    readonly ghaSecretRunComment: string;
    readonly azpSecretComment: string;
    readonly docSecretComment: string;
    readonly insecureConfigFallback: string;
  };
  readonly summaries: {
    readonly "GHA-001": string;
    readonly "GHA-002": { readonly writeAll: string; readonly missing: string };
    readonly "GHA-003": string;
    readonly "GHA-004": string;
    readonly "GHA-005": { readonly echoSecret: string; readonly hardcoded: string };
    readonly "GHA-006": string;
    readonly "GHA-007": string;
    readonly "GHA-008": string;
    readonly "AZP-001": { readonly explicitTrue: string; readonly missingFalse: string };
    readonly "AZP-002": string;
    readonly "AZP-003": { readonly echoSecret: string; readonly plaintextVar: string };
    readonly "AZP-004": string;
    readonly "AZP-005": { readonly template: string; readonly repoRef: string };
    readonly "AZP-006": { readonly continueOnError: string; readonly missingTimeout: string };
    readonly "AZP-007": { readonly vmImage: string; readonly missingPool: string };
    readonly "DOC-001": string;
    readonly "DOC-002": { readonly explicitRoot: string; readonly missingUser: string };
    readonly "DOC-003": string;
    readonly "DOC-004": string;
    readonly "DOC-005": string;
    readonly "DOC-006": { readonly expose: string; readonly chmod: string };
    readonly "DOC-007": string;
  };
}

export type VerifiedPatchSummaries = AssertExactRuleCoverage<
  PatchCopyCatalog["summaries"]
>;

export const RULE_COPY: Readonly<Record<Locale, VerifiedRuleCopyCatalog>> = {
  es: {
    "GHA-001": {
      withCheckout: {
        title: "Uso crítico de pull_request_target con checkout de código del PR",
        message:
          "El workflow usa `pull_request_target` (que corre con secretos y permisos de escritura de la rama base) y además hace checkout del código no confiable del PR, habilitando Poisoned Pipeline Execution (PPE).",
        remediation:
          "Reemplaza `pull_request_target` por `pull_request` para compilar/probar código de PRs, o separa la publicación privilegiada en un workflow `workflow_run` sin ejecutar código no confiable.",
      },
      triggerOnly: {
        title: "Uso riesgoso del disparador pull_request_target",
        message:
          "`pull_request_target` se ejecuta en el contexto privilegiado de la rama base con acceso a secretos; cualquier ejecución de código del PR compromete el repositorio.",
        remediation:
          "Reemplaza `pull_request_target` por `pull_request` para compilar/probar código de PRs, o separa la publicación privilegiada en un workflow `workflow_run` sin ejecutar código no confiable.",
      },
    },
    "GHA-002": {
      writeAll: {
        title: "Permisos excesivos de GITHUB_TOKEN (write-all)",
        message:
          "`permissions: write-all` otorga escritura total sobre código, paquetes, issues y releases al token del workflow.",
        remediation:
          "Aplica mínimo privilegio declarando `permissions: { contents: read }` a nivel superior y agrega permisos de escritura únicamente en el job que los requiera.",
      },
      missingTopLevel: {
        title: "Bloque top-level permissions faltante en el workflow",
        message:
          "No se definió un bloque `permissions:` a nivel superior; el `GITHUB_TOKEN` heredará permisos amplios predeterminados de la organización/repositorio.",
        remediation:
          "Declara explícitamente `permissions: { contents: read }` en la raíz del workflow y otorga permisos adicionales solo a nivel de job si son indispensables.",
      },
    },
    "GHA-003": {
      dockerDigest: (actionRef) => ({
        title: "Acción Docker sin digest SHA-256 inmutable",
        message: `La referencia \`${actionRef}\` usa una etiqueta mutable en lugar de un digest \`@sha256:...\`.`,
        remediation:
          "Fija la imagen Docker mediante su digest inmutable `@sha256:<64-hex>`.",
      }),
      commitSha: (actionRef, refPart) => ({
        title: "Acción de terceros sin fijar a commit SHA de 40 caracteres",
        message: `La acción \`${actionRef}\` apunta a una referencia mutable (\`${refPart || "sin versión"}\`), lo que permite ataques de cadena de suministro si se mueve el tag o rama.`,
        remediation:
          "Fija la acción al SHA completo de commit de 40 caracteres hexadecimales (por ejemplo, `actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4`).",
      }),
    },
    "GHA-004": {
      blockRun: (expr) => ({
        title: "Inyección de script mediante expresión no confiable en run",
        message: `La expresión controlada por atacantes \`${expr}\` se interpola directamente dentro de un bloque \`run:\`, permitiendo ejecución arbitraria de comandos.`,
        remediation:
          "Pasa el valor mediante una variable de entorno en `env:` (por ejemplo, `PR_TITLE: ${{ github.event.pull_request.title }}`) y cítala entre comillas dobles (`\"$PR_TITLE\"`) en el shell.",
      }),
      inlineRun: (expr) => ({
        title: "Inyección de script mediante expresión no confiable en run",
        message: `La expresión controlada por atacantes \`${expr}\` se interpola directamente en \`run:\`, permitiendo ejecución arbitraria de comandos.`,
        remediation:
          "Asigna la expresión en un bloque `env:` intermedio y referencia la variable entre comillas en el comando shell.",
      }),
    },
    "GHA-005": {
      echoSecretBlock: {
        title: "Exposición de secreto de GitHub en salida estándar",
        message:
          "Se imprime una referencia `${{ secrets.* }}` mediante `echo`/`printf`, exponiendo potencialmente credenciales en logs o artefactos.",
        remediation:
          "Elimina cualquier impresión de secretos en stdout/stderr y pásalos exclusivamente como variables de entorno a las herramientas que los necesiten.",
      },
      echoSecretInline: {
        title: "Exposición de secreto de GitHub en salida estándar",
        message:
          "Se imprime una referencia `${{ secrets.* }}` en salida estándar, exponiendo potencialmente credenciales en logs.",
        remediation:
          "Nunca imprimas secretos en consola; pásalos solo por variables de entorno a comandos confiables.",
      },
      hardcodedEnv: (key) => ({
        title: "Secreto o token hardcodeado en bloque env",
        message: `La variable \`${key}\` contiene una credencial literal en el workflow en lugar de provenir de GitHub Secrets o de OIDC.`,
        remediation:
          "Revoca el secreto expuesto, almacénalo en GitHub Actions Secrets y referéncialo mediante `${{ secrets.NOMBRE_SECRETO }}` o federación OIDC.",
      }),
    },
    "GHA-006": {
      blockPipe: {
        title: "Ejecución remota sin verificación (curl/wget | sh)",
        message:
          "Descargar y ejecutar un script remoto directamente en un shell (`curl | bash` / `wget | sh`) permite compromiso instantáneo de la cadena de suministro.",
        remediation:
          "Instala herramientas desde registros oficiales con checksum SHA-256 verificado o utiliza una acción/imagen fijada por digest inmutable.",
      },
      inlinePipe: {
        title: "Ejecución remota sin verificación (curl/wget | sh)",
        message:
          "Ejecutar scripts descargados directamente desde internet (`curl | sh` / `wget | bash`) compromete la integridad del pipeline.",
        remediation:
          "Descarga artefactos versionados, verifica su hash SHA-256 o usa acciones fijadas por commit SHA.",
      },
    },
    "GHA-007": {
      missingTimeout: (jobName) => ({
        title: `Ausencia de timeout-minutes en el job '${jobName}'`,
        message: `El job \`${jobName}\` no define \`timeout-minutes\`, heredando el máximo de 360 minutos de GitHub Actions ante bloqueos o abuso de cómputo.`,
        remediation:
          "Agrega `timeout-minutes: 15` (o el tiempo máximo esperado del job) para acotar consumo y evitar runners colgados.",
      }),
    },
    "GHA-008": {
      selfHosted: {
        title: "Uso de runner self-hosted sin garantía de aislamiento efímero",
        message:
          "Los runners `self-hosted` pueden conservar estado, credenciales y acceso a red interna entre ejecuciones, especialmente ante PRs externos.",
        remediation:
          "Prefiere runners gestionados efímeros con versión fija (`ubuntu-24.04`) o asegura runners self-hosted efímeros y aislados por red exclusivamente para ramas protegidas.",
      },
      floatingRunner: (runnerLabel) => ({
        title: "Etiqueta de runner flotante u obsoleta en runs-on",
        message: `La etiqueta \`${runnerLabel}\` es flotante u obsoleta, reduciendo la reproducibilidad y el control del entorno de ejecución.`,
        remediation:
          "Fija explícitamente una imagen de runner soportada y estable, como `ubuntu-24.04`.",
      }),
    },
    "AZP-001": {
      missingPersistFalse: {
        title: "checkout: self sin deshabilitar persistCredentials",
        message:
          "El paso `checkout: self` no establece explícitamente `persistCredentials: false`, pudiendo dejar el token OAuth disponible en la configuración de Git.",
        remediation:
          "Agrega `persistCredentials: false` debajo de `- checkout: self` para impedir reutilización del token en pasos posteriores.",
      },
      explicitPersistTrue: {
        title: "persistCredentials: true expone el token OAuth en el agente",
        message:
          "`persistCredentials: true` deja las credenciales de acceso al repositorio almacenadas en `.git/config` durante toda la ejecución del job.",
        remediation:
          "Configura `persistCredentials: false` en el paso `- checkout: self`.",
      },
    },
    "AZP-002": {
      untrustedVar: (varExpr) => ({
        title: "Inyección de comandos con variable de build/PR no confiable",
        message: `La variable \`${varExpr}\` puede contener caracteres de control de shell suministrados por un commit o PR externo y se expande antes de ejecutar el script.`,
        remediation:
          "Mapea la variable a través del bloque `env:` del paso y consúmela citada (`\"$VAR\"`) en lugar de interpolarla directamente con `$(...)`.",
      }),
    },
    "AZP-003": {
      echoSecret: {
        title: "Exposición de secreto en logs de script",
        message:
          "Se imprime una variable sensible en stdout (`echo` / `Write-Host`), arriesgando filtración de secretos o PATs en los logs del pipeline.",
        remediation:
          "Elimina la impresión de variables sensibles y marca las credenciales como variables secretas en Library / Azure Key Vault.",
      },
      plaintextListVar: (varName) => ({
        title: "Secreto o credencial en texto plano en variables",
        message: `La variable \`${varName}\` define un valor sensible en texto plano dentro del archivo YAML.`,
        remediation:
          "Mueve la credencial a un Variable Group protegido o a Azure Key Vault enlazado al pipeline.",
      }),
      plaintextMapVar: (varName) => ({
        title: "Secreto o credencial en texto plano en variables",
        message: `La variable \`${varName}\` contiene un secreto literal en el YAML del pipeline.`,
        remediation:
          "Revoca la credencial, guárdala como variable secreta en Azure DevOps Library o Azure Key Vault y nunca la incluyas en el repositorio.",
      }),
    },
    "AZP-004": {
      remoteExec: {
        title:
          "Descarga y ejecución remota sin verificación (curl/wget | sh o iex)",
        message:
          "Ejecutar código descargado directamente vía `curl | sh`, `wget | bash` o `Invoke-Expression`/`iex` abre un vector crítico de compromiso de la cadena de suministro.",
        remediation:
          "Usa tareas oficiales versionadas, contenedores con tag/digest fijo o verifica el checksum SHA-256 antes de ejecutar cualquier binario.",
      },
    },
    "AZP-005": {
      mutableTemplate: (templateRef) => ({
        title: "Template externo referenciado en una rama mutable",
        message: `El template \`${templateRef}\` apunta a una rama mutable, exponiendo el pipeline a modificaciones no revisadas.`,
        remediation:
          "Declara el repositorio en `resources.repositories` fijado a un tag inmutable (`refs/tags/vX.Y.Z`) o a un commit SHA específico.",
      }),
      mutableRepoRef: (refValue) => ({
        title: "Repositorio de recursos apuntando a rama mutable",
        message: `La referencia \`${refValue}\` apunta a una rama mutable en lugar de un tag inmutable o commit SHA.`,
        remediation:
          "Fija `ref:` a un tag firmado/inmutable (por ejemplo, `refs/tags/v1.4.0`) o a un commit SHA completo.",
      }),
    },
    "AZP-006": {
      continueOnError: {
        title:
          "continueOnError: true permite ignorar fallos de seguridad o validación",
        message:
          "`continueOnError: true` provoca que el pipeline continúe incluso si un paso de verificación o control de seguridad falla.",
        remediation:
          "Elimina `continueOnError: true` o cámbialo a `false` para que los gates de seguridad bloqueen el despliegue al detectar fallos.",
      },
      missingTimeout: {
        title: "Ausencia de timeoutInMinutes en el pipeline",
        message:
          "El pipeline no define `timeoutInMinutes`, permitiendo que jobs bloqueados consuman agentes por tiempo prolongado.",
        remediation:
          "Configura `timeoutInMinutes: 15` (o el límite apropiado para tu flujo) en cada job.",
      },
    },
    "AZP-007": {
      floatingVmImage: (vmImage) => ({
        title: "Imagen de agente flotante u obsoleta en pool.vmImage",
        message: `La imagen \`${vmImage}\` es flotante u obsoleta, lo que introduce cambios inesperados en el entorno de ejecución.`,
        remediation:
          "Fija una imagen estable y soportada explícitamente, como `vmImage: 'ubuntu-24.04'`.",
      }),
      missingPool: {
        title: "Ausencia de bloque pool explícito",
        message:
          "No se declaró un bloque `pool:` explícito, delegando la selección del agente al valor por defecto de la organización.",
        remediation:
          "Define explícitamente `pool: { vmImage: 'ubuntu-24.04' }` o un pool dedicado con controles de aprobación.",
      },
    },
    "DOC-001": {
      unpinnedFrom: (image) => ({
        title: "Imagen base FROM con :latest o sin versión/digest fijado",
        message: `La imagen base \`${image}\` usa una etiqueta flotante o carece de versión/digest, impidiendo builds reproducibles y facilitando vulnerabilidades inesperadas.`,
        remediation:
          "Fija una versión específica mínima y, idealmente, su digest inmutable (por ejemplo, `FROM node:22.14-alpine3.21@sha256:...`).",
      }),
    },
    "DOC-002": {
      missingUser: {
        title:
          "Contenedor ejecutándose como root (sin instrucción USER no privilegiada)",
        message:
          "La etapa final del Dockerfile no declara un usuario `USER` sin privilegios, por lo que el proceso correrá como `root` (UID 0).",
        remediation:
          "Crea un usuario de sistema sin privilegios o usa uno existente (por ejemplo, `USER node` o `USER 10001:10001`) antes de `CMD`/`ENTRYPOINT`.",
      },
      explicitRootUser: {
        title: "Instrucción USER explícita como root (UID 0)",
        message:
          "El Dockerfile configura explícitamente `USER root` / `USER 0` en la etapa final, elevando el impacto de cualquier vulnerabilidad en el contenedor.",
        remediation:
          "Cambia a un usuario sin privilegios (`USER nonroot` o `USER 10001:10001`) en la etapa final.",
      },
    },
    "DOC-003": {
      secretInEnvOrArg: (keyword, key) => ({
        title: `Secreto o credencial embebido en ${keyword}`,
        message: `La variable sensible \`${key}\` declarada en \`${keyword}\` queda expuesta en las capas o historial de la imagen Docker (\`docker history\`).`,
        remediation:
          "Elimina secretos de `ENV`/`ARG`; utiliza `--mount=type=secret` en BuildKit durante la construcción e inyecta credenciales solo en tiempo de ejecución.",
      }),
    },
    "DOC-004": {
      remoteAdd: {
        title: "Uso de ADD con URL remota sin verificación de integridad",
        message:
          "`ADD` descarga archivos remotos sin validar checksum ni firma y puede descomprimir archivos automáticamente sobre la imagen.",
        remediation:
          "Usa `COPY` para archivos locales o descarga sobre HTTPS verificando el hash SHA-256 explícitamente en un paso `RUN`.",
      },
    },
    "DOC-005": {
      sudoContinuation: {
        title: "Uso o instalación de sudo dentro de RUN",
        message:
          "Instalar o invocar `sudo` dentro de un contenedor amplía innecesariamente la superficie de escalada de privilegios.",
        remediation:
          "Evita `sudo` y la ejecución directa de scripts remotos; instala paquetes versionados con checksum verificado y cambia a un usuario sin privilegios mediante `USER`.",
      },
      pipeContinuation: {
        title: "Ejecución remota sin verificación (curl/wget | sh) en RUN",
        message:
          "Ejecutar scripts descargados directamente (`curl | sh` / `wget | bash`) durante el build permite inyección maliciosa en la imagen.",
        remediation:
          "Evita `sudo` y la ejecución directa de scripts remotos; instala paquetes versionados con checksum verificado y cambia a un usuario sin privilegios mediante `USER`.",
      },
      sudoInstruction: {
        title: "Uso o instalación de sudo dentro de RUN",
        message:
          "Instalar o invocar `sudo` dentro de un contenedor incrementa el riesgo de escalada de privilegios.",
        remediation:
          "Elimina `sudo` y los pipes remotos; instala dependencias fijadas con verificación de integridad.",
      },
      pipeInstruction: {
        title: "Ejecución remota sin verificación (curl/wget | sh) en RUN",
        message:
          "Ejecutar scripts remotos directamente (`curl | sh` / `wget | bash`) compromete la cadena de suministro de la imagen.",
        remediation:
          "Elimina `sudo` y los pipes remotos; instala dependencias fijadas con verificación de integridad.",
      },
    },
    "DOC-006": {
      chmodContinuation: {
        title: "Permisos excesivos (chmod 777) en RUN",
        message:
          "`chmod 777` otorga lectura, escritura y ejecución a todos los usuarios del contenedor.",
        remediation:
          "Usa permisos mínimos específicos (`chmod 0755` para ejecutables o `0644` para archivos) y `chown` hacia el usuario no privilegiado.",
      },
      chmodInstruction: {
        title: "Permisos excesivos (chmod 777) en RUN",
        message:
          "`chmod 777` concede escritura y ejecución global a cualquier proceso o usuario dentro del contenedor.",
        remediation:
          "Aplica permisos restrictivos (`0755`/`0644`) y propiedad específica para el usuario de ejecución.",
      },
      sensitivePort: (port) => ({
        title: `Exposición de puerto administrativo sensible (EXPOSE ${port})`,
        message: `Exponer el puerto \`${port}\` (SSH/Telnet) en un contenedor contradice la inmutabilidad y amplía la superficie de ataque.`,
        remediation:
          "Elimina `EXPOSE 22` y el demonio SSH del contenedor; utiliza `docker exec` o mecanismos controlados del orquestador para depuración.",
      }),
    },
    "DOC-007": {
      missingHealthcheck: {
        title: "Ausencia de instrucción HEALTHCHECK en la etapa final",
        message:
          "Sin `HEALTHCHECK`, el runtime de contenedores no puede detectar de forma nativa si el servicio está degradado o bloqueado.",
        remediation:
          "Añade una instrucción `HEALTHCHECK --interval=30s --timeout=3s CMD ...` verificando un endpoint local de salud.",
      },
    },
  },
  en: {
    "GHA-001": {
      withCheckout: {
        title: "Critical use of pull_request_target with untrusted PR checkout",
        message:
          "The workflow triggers on `pull_request_target` (running with base-branch secrets and write permissions) while checking out untrusted PR code, enabling Poisoned Pipeline Execution (PPE).",
        remediation:
          "Replace `pull_request_target` with `pull_request` when building or testing PR code, or isolate privileged publishing in a separate `workflow_run` workflow that never executes untrusted code.",
      },
      triggerOnly: {
        title: "Risky pull_request_target workflow trigger",
        message:
          "`pull_request_target` runs in the privileged base-branch context with secret access; any execution of untrusted PR content can compromise the repository.",
        remediation:
          "Replace `pull_request_target` with `pull_request` when building or testing PR code, or isolate privileged publishing in a separate `workflow_run` workflow that never executes untrusted code.",
      },
    },
    "GHA-002": {
      writeAll: {
        title: "Excessive GITHUB_TOKEN permissions (write-all)",
        message:
          "`permissions: write-all` grants full write access across repository contents, packages, issues, and releases to the workflow token.",
        remediation:
          "Enforce least privilege by declaring `permissions: { contents: read }` at the top level and granting write scopes only at the specific job that requires them.",
      },
      missingTopLevel: {
        title: "Missing top-level permissions block in workflow",
        message:
          "No top-level `permissions:` block is defined; `GITHUB_TOKEN` will inherit potentially broad default repository or organization permissions.",
        remediation:
          "Explicitly declare `permissions: { contents: read }` at the root of the workflow and elevate permissions only on individual jobs when strictly required.",
      },
    },
    "GHA-003": {
      dockerDigest: (actionRef) => ({
        title: "Docker action without immutable SHA-256 digest",
        message: `Reference \`${actionRef}\` uses a mutable tag instead of an immutable \`@sha256:...\` digest.`,
        remediation:
          "Pin the Docker container action to its immutable `@sha256:<64-hex>` digest.",
      }),
      commitSha: (actionRef, refPart) => ({
        title: "Third-party action not pinned to a 40-char commit SHA",
        message: `Action \`${actionRef}\` points to a mutable ref (\`${refPart || "unversioned"}\`), allowing supply-chain compromise if the tag or branch is moved.`,
        remediation:
          "Pin the action to a full 40-character hexadecimal commit SHA (for example, `actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4`).",
      }),
    },
    "GHA-004": {
      blockRun: (expr) => ({
        title: "Script injection via untrusted expression in run block",
        message: `Attacker-controlled expression \`${expr}\` is interpolated directly inside a \`run:\` block, allowing arbitrary command execution.`,
        remediation:
          "Pass the expression through a step `env:` variable (e.g., `PR_TITLE: ${{ github.event.pull_request.title }}`) and double-quote it (`\"$PR_TITLE\"`) in the shell.",
      }),
      inlineRun: (expr) => ({
        title: "Script injection via untrusted expression in run step",
        message: `Attacker-controlled expression \`${expr}\` is interpolated directly in \`run:\`, enabling arbitrary shell command injection.`,
        remediation:
          "Assign the expression in an intermediate `env:` block and reference the environment variable inside double quotes in the shell command.",
      }),
    },
    "GHA-005": {
      echoSecretBlock: {
        title: "GitHub secret printed to standard output",
        message:
          "A `${{ secrets.* }}` reference is printed via `echo`/`printf`, risking credential leakage in build logs or artifacts.",
        remediation:
          "Remove any stdout/stderr printing of secrets and pass them strictly as environment variables to the tools that require them.",
      },
      echoSecretInline: {
        title: "GitHub secret printed to standard output",
        message:
          "A `${{ secrets.* }}` reference is printed to standard output, risking credential exposure in workflow logs.",
        remediation:
          "Never print secrets to console output; pass them exclusively via environment variables to trusted commands.",
      },
      hardcodedEnv: (key) => ({
        title: "Hardcoded secret or token in env block",
        message: `Environment variable \`${key}\` contains a literal credential in the workflow file instead of referencing GitHub Secrets or OIDC.`,
        remediation:
          "Revoke the exposed credential, store it in GitHub Actions Secrets, and reference it via `${{ secrets.SECRET_NAME }}` or OIDC federation.",
      }),
    },
    "GHA-006": {
      blockPipe: {
        title: "Unverified remote script execution (curl/wget | sh)",
        message:
          "Downloading and piping a remote script directly into a shell (`curl | bash` / `wget | sh`) enables immediate supply-chain compromise.",
        remediation:
          "Install tools from official registries with verified SHA-256 checksums or use an action/container pinned by immutable digest.",
      },
      inlinePipe: {
        title: "Unverified remote script execution (curl/wget | sh)",
        message:
          "Executing scripts piped directly from the internet (`curl | sh` / `wget | bash`) undermines pipeline integrity.",
        remediation:
          "Download versioned artifacts, verify their SHA-256 checksum, or use SHA-pinned actions.",
      },
    },
    "GHA-007": {
      missingTimeout: (jobName) => ({
        title: `Missing timeout-minutes on job '${jobName}'`,
        message: `Job \`${jobName}\` omits \`timeout-minutes\`, inheriting GitHub Actions' 360-minute default if a step hangs or compute is abused.`,
        remediation:
          "Add `timeout-minutes: 15` (or the expected upper bound for the job) to cap compute usage and prevent hung runners.",
      }),
    },
    "GHA-008": {
      selfHosted: {
        title: "Self-hosted runner used without ephemeral isolation guarantees",
        message:
          "`self-hosted` runners can retain state, credentials, and internal network reachability across runs, especially dangerous on external PRs.",
        remediation:
          "Prefer ephemeral managed runners with a pinned image (`ubuntu-24.04`) or ensure ephemeral, network-isolated self-hosted runners restricted to protected branches.",
      },
      floatingRunner: (runnerLabel) => ({
        title: "Floating or deprecated runner label in runs-on",
        message: `Runner label \`${runnerLabel}\` is floating or deprecated, reducing build reproducibility and execution environment control.`,
        remediation:
          "Pin an explicit, supported runner image version such as `ubuntu-24.04`.",
      }),
    },
    "AZP-001": {
      missingPersistFalse: {
        title: "checkout: self without disabling persistCredentials",
        message:
          "The `checkout: self` step does not explicitly set `persistCredentials: false`, which can leave the OAuth token accessible in Git config.",
        remediation:
          "Add `persistCredentials: false` under `- checkout: self` to prevent token reuse in subsequent pipeline steps.",
      },
      explicitPersistTrue: {
        title: "persistCredentials: true exposes OAuth token on agent",
        message:
          "`persistCredentials: true` leaves repository credentials stored in `.git/config` throughout the entire job execution.",
        remediation:
          "Set `persistCredentials: false` on the `- checkout: self` step.",
      },
    },
    "AZP-002": {
      untrustedVar: (varExpr) => ({
        title: "Command injection via untrusted build/PR variable",
        message: `Variable \`${varExpr}\` may contain attacker-controlled shell metacharacters from a commit or PR and is expanded prior to script execution.`,
        remediation:
          "Map the variable through the step's `env:` block and double-quote it (`\"$VAR\"`) instead of interpolating `$(...)` directly.",
      }),
    },
    "AZP-003": {
      echoSecret: {
        title: "Secret variable printed in script logs",
        message:
          "A sensitive variable is printed to stdout (`echo` / `Write-Host`), risking secret or PAT leakage in pipeline logs.",
        remediation:
          "Remove console printing of sensitive variables and store credentials as secret variables in Library or Azure Key Vault.",
      },
      plaintextListVar: (varName) => ({
        title: "Plaintext secret or credential in variables block",
        message: `Variable \`${varName}\` defines a sensitive value in plaintext inside the YAML file.`,
        remediation:
          "Move the credential to a protected Variable Group or an Azure Key Vault linked to the pipeline.",
      }),
      plaintextMapVar: (varName) => ({
        title: "Plaintext secret or credential in variables block",
        message: `Variable \`${varName}\` contains a literal secret in the pipeline YAML.`,
        remediation:
          "Revoke the credential, store it as a secret variable in Azure DevOps Library or Azure Key Vault, and never commit it to source control.",
      }),
    },
    "AZP-004": {
      remoteExec: {
        title:
          "Unverified remote download and execution (curl/wget | sh or iex)",
        message:
          "Executing remotely fetched code directly via `curl | sh`, `wget | bash`, or `Invoke-Expression`/`iex` opens a critical supply-chain attack vector.",
        remediation:
          "Use versioned official tasks, tag/digest-pinned containers, or verify the SHA-256 checksum before executing any binary.",
      },
    },
    "AZP-005": {
      mutableTemplate: (templateRef) => ({
        title: "External template referenced on a mutable branch",
        message: `Template \`${templateRef}\` targets a mutable branch, exposing the pipeline to unreviewed upstream changes.`,
        remediation:
          "Declare the repository under `resources.repositories` pinned to an immutable tag (`refs/tags/vX.Y.Z`) or a full commit SHA.",
      }),
      mutableRepoRef: (refValue) => ({
        title: "Resource repository pointing to a mutable branch",
        message: `Reference \`${refValue}\` points to a mutable branch instead of an immutable tag or commit SHA.`,
        remediation:
          "Pin `ref:` to a signed/immutable tag (for example, `refs/tags/v1.4.0`) or a full commit SHA.",
      }),
    },
    "AZP-006": {
      continueOnError: {
        title:
          "continueOnError: true allows bypassing failed security or validation steps",
        message:
          "`continueOnError: true` allows the pipeline to proceed even when a verification or security gate fails.",
        remediation:
          "Remove `continueOnError: true` or set it to `false` so failed security gates block downstream stages.",
      },
      missingTimeout: {
        title: "Missing timeoutInMinutes in pipeline",
        message:
          "The pipeline does not define `timeoutInMinutes`, allowing hung jobs to tie up agents for extended periods.",
        remediation:
          "Configure `timeoutInMinutes: 15` (or an appropriate upper limit) on every job.",
      },
    },
    "AZP-007": {
      floatingVmImage: (vmImage) => ({
        title: "Floating or deprecated agent image in pool.vmImage",
        message: `Agent image \`${vmImage}\` is floating or deprecated, introducing unexpected execution environment drift.`,
        remediation:
          "Pin a stable, explicitly supported agent image such as `vmImage: 'ubuntu-24.04'`.",
      }),
      missingPool: {
        title: "Missing explicit pool block",
        message:
          "No explicit `pool:` block is declared, delegating agent selection to organization defaults.",
        remediation:
          "Explicitly define `pool: { vmImage: 'ubuntu-24.04' }` or a dedicated agent pool with approval controls.",
      },
    },
    "DOC-001": {
      unpinnedFrom: (image) => ({
        title: "Base image FROM uses :latest or lacks pinned version/digest",
        message: `Base image \`${image}\` uses a floating tag or omits a version/digest, preventing reproducible builds and introducing unexpected vulnerabilities.`,
        remediation:
          "Pin an explicit minimal version tag and, ideally, its immutable digest (e.g., `FROM node:22.14-alpine3.21@sha256:...`).",
      }),
    },
    "DOC-002": {
      missingUser: {
        title:
          "Container running as root (missing unprivileged USER instruction)",
        message:
          "The final Dockerfile stage declares no unprivileged `USER`, so the container process will execute as `root` (UID 0).",
        remediation:
          "Create or switch to an unprivileged system user (e.g., `USER node` or `USER 10001:10001`) before `CMD`/`ENTRYPOINT`.",
      },
      explicitRootUser: {
        title: "Explicit USER root (UID 0) in final stage",
        message:
          "The Dockerfile explicitly sets `USER root` / `USER 0` in the final stage, amplifying the blast radius of any container breakout or RCE.",
        remediation:
          "Switch to an unprivileged user (`USER nonroot` or `USER 10001:10001`) in the final runtime stage.",
      },
    },
    "DOC-003": {
      secretInEnvOrArg: (keyword, key) => ({
        title: `Secret or credential embedded in ${keyword}`,
        message: `Sensitive variable \`${key}\` declared in \`${keyword}\` persists in Docker image layers or build history (\`docker history\`).`,
        remediation:
          "Remove secrets from `ENV`/`ARG`; use BuildKit `--mount=type=secret` at build time and inject runtime secrets via orchestrator environment.",
      }),
    },
    "DOC-004": {
      remoteAdd: {
        title: "Remote URL in ADD without integrity verification",
        message:
          "`ADD` fetches remote URLs without checksum or signature verification and may auto-extract archives unpredictably.",
        remediation:
          "Use `COPY` for local files or download over HTTPS with explicit SHA-256 verification inside a `RUN` step.",
      },
    },
    "DOC-005": {
      sudoContinuation: {
        title: "Use or installation of sudo inside RUN",
        message:
          "Installing or invoking `sudo` inside a container unnecessarily expands the privilege-escalation attack surface.",
        remediation:
          "Avoid `sudo` and piped remote scripts; install versioned packages with verified checksums and drop privileges via `USER`.",
      },
      pipeContinuation: {
        title: "Unverified remote script execution (curl/wget | sh) in RUN",
        message:
          "Piping downloaded scripts directly to a shell (`curl | sh` / `wget | bash`) during image build enables supply-chain injection.",
        remediation:
          "Avoid `sudo` and piped remote scripts; install versioned packages with verified checksums and drop privileges via `USER`.",
      },
      sudoInstruction: {
        title: "Use or installation of sudo inside RUN",
        message:
          "Installing or invoking `sudo` inside a container increases privilege-escalation risk.",
        remediation:
          "Remove `sudo` and remote shell pipes; install pinned dependencies with integrity verification.",
      },
      pipeInstruction: {
        title: "Unverified remote script execution (curl/wget | sh) in RUN",
        message:
          "Executing remote scripts directly (`curl | sh` / `wget | bash`) compromises container image supply-chain integrity.",
        remediation:
          "Remove `sudo` and remote shell pipes; install pinned dependencies with integrity verification.",
      },
    },
    "DOC-006": {
      chmodContinuation: {
        title: "Overly permissive file mode (chmod 777) in RUN",
        message:
          "`chmod 777` grants world read, write, and execute permissions to every user inside the container.",
        remediation:
          "Apply least-privilege permissions (`chmod 0755` for executables or `0644` for files) and `chown` to the unprivileged runtime user.",
      },
      chmodInstruction: {
        title: "Overly permissive file mode (chmod 777) in RUN",
        message:
          "`chmod 777` grants global write and execute access to any process or user inside the container.",
        remediation:
          "Use restrictive permissions (`0755`/`0644`) and explicit ownership for the runtime user.",
      },
      sensitivePort: (port) => ({
        title: `Sensitive administrative port exposed (EXPOSE ${port})`,
        message: `Exposing port \`${port}\` (SSH/Telnet) in a container violates immutability practices and expands attack surface.`,
        remediation:
          "Remove `EXPOSE 22` and any SSH daemon from the image; use orchestrator debugging channels when needed.",
      }),
    },
    "DOC-007": {
      missingHealthcheck: {
        title: "Missing HEALTHCHECK instruction in final stage",
        message:
          "Without `HEALTHCHECK`, the container runtime cannot natively detect degraded or deadlocked application states.",
        remediation:
          "Add a `HEALTHCHECK --interval=30s --timeout=3s CMD ...` instruction probing a local health endpoint.",
      },
    },
  },
};

export const PATCH_COPY: Readonly<Record<Locale, PatchCopyCatalog>> = {
  es: {
    placeholders: {
      dockerDigest64: "<digest-sha256-de-64-caracteres>",
      fullCommitSha40: "<commit-sha-completo-40-hex>",
      pinnedVersionComment: "versión fijada",
      immutableDigest: "<digest-inmutable>",
      fixedVersion: "<version-fija>",
      expectedSha256: "<sha256-esperado>",
      ghaSecretComment: "# Usa el secreto vía env: sin imprimirlo en stdout",
      ghaSecretRunComment:
        'run: ./scripts/deploy.sh # consume "$DEPLOY_TOKEN" internamente',
      azpSecretComment:
        "# Secreto consumido internamente vía env: sin impresión en stdout",
      docSecretComment:
        "# Inyecta el secreto solo en runtime o vía BuildKit:",
      insecureConfigFallback: "# Configuración insegura",
    },
    summaries: {
      "GHA-001":
        "Sustituye `pull_request_target` por `pull_request` y evita hacer checkout de código no confiable en contexto privilegiado.",
      "GHA-002": {
        writeAll:
          "Reemplaza `permissions: write-all` por mínimo privilegio (`contents: read`).",
        missing:
          "Declara explícitamente `permissions: { contents: read }` en la raíz del workflow.",
      },
      "GHA-003":
        "Fija la acción externa a un commit SHA inmutable de 40 caracteres hexadecimales.",
      "GHA-004":
        "Mueve la expresión no confiable a `env:` y cítala entre comillas dobles en el shell para neutralizar la inyección.",
      "GHA-005": {
        echoSecret:
          "Elimina la impresión de `${{ secrets.* }}` en stdout y pásalo únicamente por entorno al comando destino.",
        hardcoded:
          "Reemplaza la credencial literal por una referencia a GitHub Actions Secrets o federación OIDC.",
      },
      "GHA-006":
        "Evita ejecutar scripts remotos directamente en un shell; descarga, verifica el hash SHA-256 y luego ejecuta.",
      "GHA-007":
        "Añade un límite explícito `timeout-minutes` al job para prevenir bloqueos o abuso de cómputo.",
      "GHA-008":
        "Fija una imagen de runner efímero y estable (`ubuntu-24.04`) en lugar de `self-hosted` o etiquetas flotantes.",
      "AZP-001": {
        explicitTrue:
          "Deshabilita la persistencia del token OAuth en `.git/config` con `persistCredentials: false`.",
        missingFalse:
          "Agrega explícitamente `persistCredentials: false` debajo de `- checkout: self`.",
      },
      "AZP-002":
        "Mapea la variable de build/PR mediante `env:` y consúmela citada (`\"$VAR\"`) en el script.",
      "AZP-003": {
        echoSecret:
          "Elimina la impresión de variables secretas en consola para evitar fugas en logs de Azure DevOps.",
        plaintextVar:
          "Sustituye la credencial en texto plano por un Variable Group protegido o Azure Key Vault.",
      },
      "AZP-004":
        "Reemplaza la descarga y ejecución remota (`curl | sh` / `iex`) por un contenedor o binario versionado con checksum verificado.",
      "AZP-005": {
        template:
          "Referencia el template desde un repositorio fijado por tag inmutable o commit SHA en `resources.repositories`.",
        repoRef:
          "Fija la referencia del repositorio de recursos a un tag inmutable en lugar de una rama mutable.",
      },
      "AZP-006": {
        continueOnError:
          "Impide que el pipeline ignore fallos en controles de seguridad estableciendo `continueOnError: false`.",
        missingTimeout:
          "Define un límite explícito `timeoutInMinutes` en el job para acotar el tiempo de ejecución.",
      },
      "AZP-007": {
        vmImage:
          "Fija una imagen estable y soportada (`ubuntu-24.04`) en `pool.vmImage`.",
        missingPool:
          "Declara explícitamente un bloque `pool:` con una imagen estable.",
      },
      "DOC-001":
        "Fija una versión explícita y digest `@sha256:` inmutable en la instrucción `FROM`.",
      "DOC-002": {
        explicitRoot:
          "Cambia `USER root` por un usuario sin privilegios en la etapa final.",
        missingUser:
          "Añade un usuario no privilegiado antes de `CMD`/`ENTRYPOINT` para evitar ejecución como `root`.",
      },
      "DOC-003":
        "Elimina credenciales de `ENV`/`ARG` e inyéctalas en build con `--mount=type=secret` o solo en tiempo de ejecución.",
      "DOC-004":
        "Sustituye `ADD` remoto por `COPY` local o descarga HTTPS con verificación explícita de hash SHA-256.",
      "DOC-005":
        "Elimina `sudo` y pipes remotos (`curl | sh`); instala únicamente paquetes necesarios y limpia la caché en la misma capa.",
      "DOC-006": {
        expose:
          "Elimina la exposición de puertos administrativos (`22`/`23`) y expón solo el puerto de aplicación.",
        chmod:
          "Sustituye `chmod 777` por permisos mínimos restrictivos (`0755` / `0644`).",
      },
      "DOC-007":
        "Añade una instrucción `HEALTHCHECK` en la etapa final para monitorear la salud del proceso.",
    },
  },
  en: {
    placeholders: {
      dockerDigest64: "<64-char-sha256-digest>",
      fullCommitSha40: "<full-40-hex-commit-sha>",
      pinnedVersionComment: "pinned version",
      immutableDigest: "<immutable-digest>",
      fixedVersion: "<pinned-version>",
      expectedSha256: "<expected-sha256>",
      ghaSecretComment: "# Consume secret via env: without printing to stdout",
      ghaSecretRunComment:
        'run: ./scripts/deploy.sh # reads "$DEPLOY_TOKEN" internally',
      azpSecretComment:
        "# Secret consumed internally via env: without stdout logging",
      docSecretComment:
        "# Inject secret at runtime only or via BuildKit:",
      insecureConfigFallback: "# Insecure configuration",
    },
    summaries: {
      "GHA-001":
        "Replace `pull_request_target` with `pull_request` and avoid checking out untrusted PR code in a privileged context.",
      "GHA-002": {
        writeAll:
          "Replace `permissions: write-all` with least-privilege permissions (`contents: read`).",
        missing:
          "Explicitly declare `permissions: { contents: read }` at the root of the workflow.",
      },
      "GHA-003":
        "Pin the third-party action to an immutable 40-character hexadecimal commit SHA.",
      "GHA-004":
        "Move the untrusted expression into `env:` and double-quote the variable in the shell to neutralize command injection.",
      "GHA-005": {
        echoSecret:
          "Remove stdout printing of `${{ secrets.* }}` and pass it strictly via environment variables to the target command.",
        hardcoded:
          "Replace the hardcoded credential with a GitHub Actions Secret reference or OIDC federation.",
      },
      "GHA-006":
        "Do not pipe remote scripts directly into a shell; download, verify the SHA-256 hash, and only then execute.",
      "GHA-007":
        "Add an explicit `timeout-minutes` cap to the job to prevent hung runners or compute abuse.",
      "GHA-008":
        "Pin a stable ephemeral runner image (`ubuntu-24.04`) instead of `self-hosted` or floating runner labels.",
      "AZP-001": {
        explicitTrue:
          "Disable OAuth token persistence in `.git/config` with `persistCredentials: false`.",
        missingFalse:
          "Explicitly add `persistCredentials: false` under `- checkout: self`.",
      },
      "AZP-002":
        "Map the untrusted build/PR variable via `env:` and double-quote it (`\"$VAR\"`) in the script.",
      "AZP-003": {
        echoSecret:
          "Remove console printing of secret variables to prevent leakage in Azure DevOps logs.",
        plaintextVar:
          "Replace the plaintext credential with a protected Variable Group or Azure Key Vault reference.",
      },
      "AZP-004":
        "Replace remote script piping (`curl | sh` / `iex`) with a versioned container or checksum-verified binary.",
      "AZP-005": {
        template:
          "Reference the template from a repository pinned to an immutable tag or commit SHA in `resources.repositories`.",
        repoRef:
          "Pin the resource repository `ref:` to an immutable tag instead of a mutable branch.",
      },
      "AZP-006": {
        continueOnError:
          "Prevent failed security controls from being ignored by setting `continueOnError: false`.",
        missingTimeout:
          "Set an explicit `timeoutInMinutes` limit on the job to bound execution time.",
      },
      "AZP-007": {
        vmImage:
          "Pin a stable, supported agent image (`ubuntu-24.04`) in `pool.vmImage`.",
        missingPool:
          "Explicitly declare a `pool:` block with a pinned agent image.",
      },
      "DOC-001":
        "Pin an explicit version tag and immutable `@sha256:` digest in the `FROM` instruction.",
      "DOC-002": {
        explicitRoot:
          "Replace `USER root` with an unprivileged user in the final stage.",
        missingUser:
          "Add an unprivileged user before `CMD`/`ENTRYPOINT` so the container does not run as `root`.",
      },
      "DOC-003":
        "Remove credentials from `ENV`/`ARG` and inject them at build time via `--mount=type=secret` or only at runtime.",
      "DOC-004":
        "Replace remote `ADD` with local `COPY` or an HTTPS download verified against an explicit SHA-256 checksum.",
      "DOC-005":
        "Remove `sudo` and remote shell pipes (`curl | sh`); install only required packages and clean apt caches in the same layer.",
      "DOC-006": {
        expose:
          "Remove administrative port exposure (`22`/`23`) and expose only the application port.",
        chmod:
          "Replace `chmod 777` with restrictive least-privilege permissions (`0755` / `0644`).",
      },
      "DOC-007":
        "Add a `HEALTHCHECK` instruction in the final stage to monitor container health.",
    },
  },
};
