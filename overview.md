# Trivy - Installer & Scanner for Azure Pipelines

Run Trivy in Azure DevOps using two independent Node.js 24 tasks. Install the official verified binary and run security scans without manual installation scripts.

| Task | Purpose |
| --- | --- |
| **Trivy Installer** (`TrivyInstaller@0`) | Install the latest stable or a pinned version, revalidating the cached executable SHA-256. |
| **Trivy Scan** (`TrivyScan@0`) | Scan images, directories, Git repositories, IaC, rootfs, SBOM and Kubernetes. |

## Install Trivy

~~~yaml
- task: TrivyInstaller@0
  inputs:
    version: 'latest'
~~~

The default version is latest; inputs can be omitted. The installer resolves the official latest stable release on every run. Pin a version such as 0.76.1 for reproducibility. Supported distributions: Linux x64/ARM64, macOS x64/ARM64 and Windows x64. The verified cache is organized by version, operating system and architecture. The binary is available to subsequent tasks in the same job.

## Scan a private ACR image

Authenticate to the registry first in the same job.

~~~yaml
steps:
- task: Docker@2
  displayName: 'ACR | Login'
  inputs:
    command: 'login'
    containerRegistry: 'MyACRServiceConnection'
- task: TrivyInstaller@0
- task: TrivyScan@0
  displayName: 'Trivy | Scan image'
  inputs:
    command: 'image'
    target: 'myacr.azurecr.io/my-api:$(Build.BuildId)'
    scanners: 'vuln,secret'
    severity: 'HIGH,CRITICAL'
    ignoreUnfixed: true
    format: 'json'
    output: '$(Build.ArtifactStagingDirectory)/trivy.json'
    exitCode: '1'
- task: PublishPipelineArtifact@1
  displayName: 'Publish report'
  condition: always()
  inputs:
    targetPath: '$(Build.ArtifactStagingDirectory)'
    artifact: 'trivy-report'
~~~

With exitCode: '1', findings matching the configured filters fail the task. With exitCode: '0', findings are reported without a severity gate; operational errors still fail.

## Other scans

Source code or local directories:

~~~yaml
- task: TrivyScan@0
  inputs:
    command: 'fs'
    target: '$(Build.SourcesDirectory)'
    scanners: 'vuln,secret,misconfig'
    severity: 'MEDIUM,HIGH,CRITICAL'
    format: 'sarif'
    output: '$(Build.ArtifactStagingDirectory)/trivy.sarif'
    exitCode: '0'
~~~

Infrastructure as code:

~~~yaml
- task: TrivyScan@0
  inputs:
    command: 'config'
    target: '$(Build.SourcesDirectory)/infra'
    scanners: 'misconfig'
    format: 'table'
~~~

Kubernetes: use command: 'k8s' with a valid kubeconfig context or cluster target. Configure authentication and agent permissions first.

## Main scan inputs

| Input | Task default | Description |
| --- | --- | --- |
| command | image | Native subcommand, including compound commands. |
| target | empty | Positional path, image, Git URL or Kubernetes context. |
| workingDirectory | $(System.DefaultWorkingDirectory) | Directory for relative paths. |
| scanners | empty | Native scanner selection. |
| severity | empty | Native severity selection. |
| format | empty | Native output format. |
| output | empty | Native report path. |
| exitCode | empty | Native exit code behavior; explicit 0 or 1 controls findings gate. |
| ignoreUnfixed | empty | Native option to ignore unfixed vulnerabilities. |
| cacheDir | empty | Vulnerability database cache directory. |
| ignorefile | empty | Native ignore file. |
| timeout | empty | Native timeout, e.g. 30m or 1h. |
| dbRepository | empty | Alternate vulnerability database repository. |
| skipDbUpdate | empty | Skip database update; requires prepared cache. |
| offlineScan | empty | Reduce external requests; requires local data. |
| insecure | empty | Disable applicable TLS validation; not recommended. |
| options | empty | JSON object of additional flags. |
| arguments | empty | JSON array of positional arguments. |

Empty native inputs preserve CLI, configuration and environment defaults. Explicit false and zero are forwarded. Flag availability depends on Trivy version and command. Use template with format: template. See the [complete input reference](https://github.com/pitinga/azure-pipelines-tasks-trivy/blob/main/docs/TASK-INPUTS.md).

## Authentication, secrets and reports

- For private ACR, use Docker@2 with a service connection or AzureCLI@2 with az acr login. Grant image read permission.
- Use secret environment variables, not plaintext passwords or tokens in YAML or arguments.
- For sensitive trivy.yaml use DownloadSecureFile@1 and pass its secureFilePath in config.
- Use native JSON for automation, SARIF for security tools, table for logs and CycloneDX/SPDX JSON for SBOMs. Publish report artifacts with an appropriate condition such as always().

## Requirements and concurrent installation

Azure Pipelines agent >= 4.265.1 with Node24; network access to releases and the vulnerability database unless suitable offline configuration is used; authentication and permissions for target resources.

Installation uses a lock per version, OS and architecture. Waits up to 15 minutes and revalidates cache after acquisition. After abrupt termination, inspect owner.json and remove .install-lock only if no installation is active. CI validates the enabled platform matrix before packaging.

[Documentation, source and examples](https://github.com/pitinga/azure-pipelines-tasks-trivy) · [Issue tracker](https://github.com/pitinga/azure-pipelines-tasks-trivy/issues)

Community extension. Trivy is an Aqua Security project; this is not an official Aqua Security extension.

## Complementary security extensions

Extend Trivy scans with independent vulnerability detection and consolidated reporting.

| Extension | Purpose | Links |
| --- | --- | --- |
| Grype - Installer & Scanner | Complement Trivy with Grype vulnerability scanning and Syft for SBOM workflows. | [Marketplace](https://marketplace.visualstudio.com/items?itemName=pitinga.azure-pipelines-tasks-grype) · [GitHub](https://github.com/pitinga/azure-pipelines-tasks-grype) |
| Vulnerability Reports & Quality Gates | Consolidate native Trivy and/or Grype JSON reports, deduplicate findings and apply fix-aware security quality gates. | [Marketplace](https://marketplace.visualstudio.com/items?itemName=pitinga.pitinga-vulnerability-report-tasks) · [GitHub](https://github.com/pitinga/azure-pipelines-tasks-vulnerability-reports) |

All three extensions can be installed and used independently.

## Explore more extensions by pitinga

| Extension | Purpose | Links |
| --- | --- | --- |
| Azure Repos Git - Tasks | Automate Azure Repos Git operations in Azure Pipelines. | [Marketplace](https://marketplace.visualstudio.com/items?itemName=pitinga.azure-pipelines-tasks-git) · [GitHub](https://github.com/pitinga/azure-pipelines-tasks-git) |
| Database Migration Tasks for Flyway OSS | Install, execute and audit Flyway OSS migrations. | [Marketplace](https://marketplace.visualstudio.com/items?itemName=pitinga.pitinga-database-migration-tasks) · [GitHub](https://github.com/pitinga/azure-pipelines-tasks-flyway) |

[Complete extension catalog](https://github.com/pitinga/azure-pipelines-tasks-vulnerability-reports/blob/main/docs/EXTENSIONS.md) · [View all Marketplace extensions](https://marketplace.visualstudio.com/publishers/pitinga) · [GitHub projects](https://github.com/pitinga)


**Self-hosted agents:** keep each agent's physical `$(Agent.ToolsDirectory)` separate when scanners run concurrently. Sharing it is not recommended; administrators must manage concurrency if overriding it. The installer prepares an agent-local database by default; use `prepareDatabase: false` for binary-only installation.
