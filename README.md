# Trivy - Installer & Scanner

Node.js 24, minimum agent 4.265.1. The canonical CLI contract is based on the official Trivy 0.76.2 help/reference: 131 documented flags, camelCase names (ignorefile remains ignorefile). All native inputs are optional; omission preserves CLI/environment/config defaults except for the prepared agent-local cache described below. Explicit false and zero are forwarded. The task defaults to command image; supply an image target for ordinary scans. No severity or scanner is forced. For lists use comma-separated native CLI values, newline-separated values or JSON string arrays. Trivy parses CSV natively (StringSlice flags); the task does not split commas. For a literal comma within one list item, use the native CSV quoting syntax, including quotes inside JSON array elements when needed. Positional arguments are not CSV. options accepts a JSON object for additional flags; arguments accepts positional values as JSON array. Do not supply secrets in task inputs; use secret environment variables. Installer version selects the executable independently of the scan's native version flag. Native report files are unchanged and explicit output paths are checked against input files. Cached binaries are rehashed; legacy markers are reinstalled.

```yaml
- task: TrivyInstaller@0
  inputs:
    version: 'latest'
- task: TrivyScan@0
  inputs:
    command: 'image'
    target: 'myregistry/app:latest'
    severity: 'HIGH,CRITICAL'
    format: 'json'
    output: '$(Build.ArtifactStagingDirectory)/trivy.json'
    exitCode: '1'
```

For source scans set command: fs and target: $(Build.SourcesDirectory). For database downloads set downloadDbOnly: true and omit target. For root options use command: '[]'. Legacy ignoreFile and additionalArguments were intentionally removed in 0.1.6; use ignorefile and options/arguments. Task Major @0 and GUIDs remain unchanged. GitHub Release and Marketplace publication are separate.

## Concurrent installation and CI (0.1.7)

The installer uses an exclusive filesystem lock per resolved Trivy version, operating system and architecture. Agents that share the same local tools cache serialize installation, recheck SHA-256 inside the lock and reuse the completed installation. Temporary installation files are staged on the cache filesystem and published by rename. Scans are not serialized. No new dependency is required.

The wait limit for an observable valid lock is 15 minutes. Unobservable Windows EPERM is retried for at most two seconds to distinguish transient deletion from persistent permission denial. Normal completion and handled errors release the lock. After abrupt process termination, the `.install-lock` directory may remain; inspect its `owner.json` (PID, hostname, start time) and remove it only after confirming no installer owns it. Locks are never forcibly stolen based on age or PID. Network filesystems must provide atomic directory creation and rename; they are not specifically certified.

CI runs Node 24 tests, real concurrent Trivy installation, native flag contract verification and real scan handler invocation on the enabled platform matrix. VSIX packaging and release run only after the required checks pass.


## Agent-local databases and concurrent scanners

Each self-hosted agent should have its own physical `$(Agent.ToolsDirectory)` (normally `$(Agent.WorkFolder)/_tool`). **Do not configure multiple concurrently scanning agents to share this directory.** A shared override can cause database/cache contention or corruption; administrators are responsible for coordination in that unsupported configuration. Existing binary installation locks remain in place, but they do not coordinate database reads and updates. Different agents and VMs with independent directories do not need shared database locks.

The installer uses verified version-specific executables from the agent tools directory, not system-installed binaries. By default, `prepareDatabase: true` prepares the persistent database cache at `$(Agent.ToolsDirectory)/pitinga-scanner-cache/trivy` on every Installer invocation, including binary cache hits, using native update/freshness checks. Set `prepareDatabase: false` for a binary-only install. Update failure fails the Installer; the managed database path is only exposed after successful preparation. No automatic remote fallback or relaxed native validation is added. In the same job, Scan uses the Installer's executable and prepared cache, disables automatic vulnerability database updates unless explicitly overridden, and keeps native analysis cache defaults. The Java database is also prepared; the Checks Bundle and other native resources retain their own update behavior. Explicit cache directory/environment or configuration inputs opt out of managed cache defaults; explicit skip/update settings remain native overrides. Database management commands remain available. Standalone Scan without a prepared database preserves the existing native behavior, including PATH lookup. Keep all managed scans and database preparation sequential within each agent job; isolation is not a security boundary between workloads sharing an OS account.

## Complete task input reference

See [all Installer and Scan inputs, declared types, required status and task defaults](docs/TASK-INPUTS.md). Native input defaults are empty, not forced CLI defaults.

## Native inputs

| Property | Flag | Type |
|---|---|---|
| all | --all | bool |
| ansibleExtraVars | --ansible-extra-vars | strings |
| ansibleInventory | --ansible-inventory | strings |
| ansiblePlaybook | --ansible-playbook | strings |
| awsRegion | --aws-region | string |
| branch | --branch | string |
| burst | --burst | int |
| cacert | --cacert | string |
| cacheBackend | --cache-backend | string |
| cacheDir | --cache-dir | string |
| cacheTtl | --cache-ttl | duration |
| cfParams | --cf-params | strings |
| checkNamespaces | --check-namespaces | strings |
| checksBundle | --checks-bundle | bool |
| checksBundleRepository | --checks-bundle-repository | string |
| commit | --commit | string |
| compliance | --compliance | string |
| config | --config | string |
| configCheck | --config-check | strings |
| configData | --config-data | strings |
| configFileSchemas | --config-file-schemas | strings |
| customHeaders | --custom-headers | strings |
| dbRepository | --db-repository | strings |
| debug | --debug | bool |
| dependencyTree | --dependency-tree | bool |
| detectionPriority | --detection-priority | string |
| disableNodeCollector | --disable-node-collector | bool |
| disableTelemetry | --disable-telemetry | bool |
| distro | --distro | string |
| dockerHost | --docker-host | string |
| downloadDbOnly | --download-db-only | bool |
| downloadJavaDbOnly | --download-java-db-only | bool |
| enableModules | --enable-modules | strings |
| excludeKinds | --exclude-kinds | strings |
| excludeNamespaces | --exclude-namespaces | strings |
| excludeNodes | --exclude-nodes | strings |
| excludeOwned | --exclude-owned | bool |
| exitCode | --exit-code | int |
| exitOnEol | --exit-on-eol | int |
| filePatterns | --file-patterns | strings |
| format | --format | string |
| generateDefaultConfig | --generate-default-config | bool |
| helmApiVersions | --helm-api-versions | strings |
| helmKubeVersion | --helm-kube-version | string |
| helmSet | --helm-set | strings |
| helmSetFile | --helm-set-file | strings |
| helmSetString | --helm-set-string | strings |
| helmValues | --helm-values | strings |
| help | --help | bool |
| ignorePolicy | --ignore-policy | string |
| ignoreStatus | --ignore-status | strings |
| ignoreUnfixed | --ignore-unfixed | bool |
| ignoredLicenses | --ignored-licenses | strings |
| ignorefile | --ignorefile | string |
| imageConfigScanners | --image-config-scanners | strings |
| imageSrc | --image-src | strings |
| includeDeprecatedChecks | --include-deprecated-checks | bool |
| includeDevDeps | --include-dev-deps | bool |
| includeKinds | --include-kinds | strings |
| includeNamespaces | --include-namespaces | strings |
| includeNonFailures | --include-non-failures | bool |
| input | --input | string |
| insecure | --insecure | bool |
| javaDb | --java-db | bool |
| javaDbRepository | --java-db-repository | strings |
| k8sVersion | --k8s-version | string |
| kubeconfig | --kubeconfig | string |
| licenseConfidenceLevel | --license-confidence-level | float |
| licenseFull | --license-full | bool |
| listAllPkgs | --list-all-pkgs | bool |
| listen | --listen | string |
| maxImageSize | --max-image-size | string |
| misconfigScanners | --misconfig-scanners | strings |
| moduleDir | --module-dir | string |
| noProgress | --no-progress | bool |
| nodeCollectorImageref | --node-collector-imageref | string |
| nodeCollectorNamespace | --node-collector-namespace | string |
| offlineScan | --offline-scan | bool |
| output | --output | string |
| outputPluginArg | --output-plugin-arg | string |
| parallel | --parallel | int |
| password | --password | strings |
| passwordStdin | --password-stdin | bool |
| pkgRelationships | --pkg-relationships | strings |
| pkgTypes | --pkg-types | strings |
| platform | --platform | string |
| podmanHost | --podman-host | string |
| qps | --qps | float |
| quiet | --quiet | bool |
| rawConfigScanners | --raw-config-scanners | strings |
| redisCa | --redis-ca | string |
| redisCert | --redis-cert | string |
| redisKey | --redis-key | string |
| redisTls | --redis-tls | bool |
| registryToken | --registry-token | string |
| regoErrorLimit | --rego-error-limit | int |
| rekorUrl | --rekor-url | string |
| removedPkgs | --removed-pkgs | bool |
| renderCause | --render-cause | strings |
| report | --report | string |
| sbomSources | --sbom-sources | strings |
| scanCache | --scan-cache | bool |
| scanners | --scanners | strings |
| secretConfig | --secret-config | string |
| server | --server | string |
| severity | --severity | strings |
| showSuppressed | --show-suppressed | bool |
| skipCheckUpdate | --skip-check-update | bool |
| skipDbUpdate | --skip-db-update | bool |
| skipDirs | --skip-dirs | strings |
| skipFiles | --skip-files | strings |
| skipImages | --skip-images | bool |
| skipJavaDbUpdate | --skip-java-db-update | bool |
| skipVersionCheck | --skip-version-check | bool |
| skipVexRepoUpdate | --skip-vex-repo-update | bool |
| tableMode | --table-mode | strings |
| tag | --tag | string |
| template | --template | string |
| tfExcludeDownloadedModules | --tf-exclude-downloaded-modules | bool |
| tfVars | --tf-vars | strings |
| timeout | --timeout | duration |
| token | --token | string |
| tokenHeader | --token-header | string |
| tolerations | --tolerations | strings |
| traceRego | --trace-rego | bool |
| username | --username | strings |
| version | --version | bool |
| vex | --vex | strings |
| vexRepo | --vex-repo | bool |
| vulnDb | --vuln-db | bool |
| vulnSeveritySource | --vuln-severity-source | strings |

## Marketplace Trusted Publishing

The manual `publish-public.yml` workflow defaults to `publish-oidc`, which submits the existing CI-approved GitHub Release VSIX using a short-lived Marketplace credential obtained from GitHub OIDC. The `oidc-probe` mode is read-only and remains available for diagnostics. Configure the Marketplace trusted publishing policy for this repository, the workflow filename and the `marketplace-production` GitHub environment restricted to `main`. Publication checks the release digest, CI provenance, task identity and duplicate Marketplace versions. No permanent PAT or repository secret is required. Marketplace publication is manual and independent of GitHub Releases.

TFX dependencies are isolated under `.github/tools/tfx` and installed using `npm ci`; `npm audit --audit-level=low` gates packaging and publication. The exact TFX version and overrides are maintained in [.github/tools/tfx/package.json](.github/tools/tfx/package.json) and its lockfile. Node24 only. The tooling is not included in the VSIX. No force audit fixes or downgrade.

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


### Cancellation and lock recovery

When the Node task receives SIGINT, SIGTERM or Windows SIGBREAK, it requests cancellation, stops the active direct native child (escalating after one second on Unix), waits for closure, and prevents subsequent native commands or success publication. Installer HTTP requests and lock waits observe cancellation. This supplements Azure agent process-tree cleanup; it cannot guarantee cleanup after forced termination or of detached descendants. Windows lock cleanup retries transient permission/busy errors for a bounded two seconds without recursive deletion or lock stealing. Persistent failures leave the lock for operator inspection. A valid observed lock has a 15-minute wait; an unobservable Windows EPERM has a short two-second permission-error retry budget. Native database recovery and Azure cancellation remain subject to native tool and agent behavior.

Version probes use the same cancellation-aware asynchronous child lifecycle as scans, with a 30-second timeout and a 1 MiB limit per output stream. Native file arguments remain strings intentionally: the Azure agent can translate `filePath` inputs before the task sees them, changing relative-path resolution against a custom `workingDirectory` or turning native mixed/CSV syntax into paths. Use absolute paths (including `DownloadSecureFile@1` outputs) when needed; the task preserves the native values and report overwrite checks.

GitHub Actions are pinned to full upstream commit SHAs with their major version recorded in comments. To update a pin, resolve the intended upstream release, verify its Node24 runtime and review the change in a pull request; keep validation and packaging green. The manual Copilot review CLI update policy remains separate from release CI.
