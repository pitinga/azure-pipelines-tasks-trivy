# Complete task input reference

All defaults are task defaults. Empty native inputs are omitted from the command line. Installer-prepared cache defaults are described in README; explicit native overrides remain available. Explicit false and zero are forwarded.

## TrivyInstaller@0

Install Trivy with SHA-256 verification and concurrent installation lock.

| Input | Type | Required | Task default | Description |
| --- | --- | --- | --- | --- |
| `version` | `string` | Yes | `latest` | `latest` resolves the official latest stable Trivy release on each run; specify `0.76.1` to pin a version. Uses the agent cache by version and architecture. |

| `prepareDatabase` | `boolean` | No | `true` | Prepare and update the vulnerability and Java databases in the agent tools directory using native Trivy commands. Set false for binary-only installation. |

## TrivyScan@0

Run Trivy scanners for images, filesystems, repositories, IaC, rootfs, SBOM and Kubernetes.

| Input | Type | Required | Task default | Description |
| --- | --- | --- | --- | --- |
| `command` | `string` | No | `image` | Native subcommand; defaults to image. Use [] for the root command. |
| `target` | `string` | No | `''` | Positional target when required by the CLI. |
| `workingDirectory` | `filePath` | No | `$(System.DefaultWorkingDirectory)` | Existing working directory used to resolve relative paths. |
| `all` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `ansibleExtraVars` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `ansibleInventory` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `ansiblePlaybook` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `awsRegion` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `branch` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `burst` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `cacert` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `cacheBackend` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `cacheDir` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `cacheTtl` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `cfParams` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `checkNamespaces` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `checksBundle` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `checksBundleRepository` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `commit` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `compliance` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `config` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `configCheck` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `configData` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `configFileSchemas` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `customHeaders` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `dbRepository` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `debug` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `dependencyTree` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `detectionPriority` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `disableNodeCollector` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `disableTelemetry` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `distro` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `dockerHost` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `downloadDbOnly` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `downloadJavaDbOnly` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `enableModules` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `excludeKinds` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `excludeNamespaces` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `excludeNodes` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `excludeOwned` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `exitCode` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `exitOnEol` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `filePatterns` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `format` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `generateDefaultConfig` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `helmApiVersions` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `helmKubeVersion` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `helmSet` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `helmSetFile` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `helmSetString` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `helmValues` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `help` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `ignorePolicy` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `ignoreStatus` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `ignoreUnfixed` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `ignoredLicenses` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `ignorefile` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `imageConfigScanners` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `imageSrc` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `includeDeprecatedChecks` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `includeDevDeps` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `includeKinds` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `includeNamespaces` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `includeNonFailures` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `input` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `insecure` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `javaDb` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `javaDbRepository` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `k8sVersion` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `kubeconfig` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `licenseConfidenceLevel` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `licenseFull` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `listAllPkgs` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `listen` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `maxImageSize` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `misconfigScanners` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `moduleDir` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `noProgress` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `nodeCollectorImageref` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `nodeCollectorNamespace` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `offlineScan` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `output` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `outputPluginArg` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `parallel` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `password` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `passwordStdin` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `pkgRelationships` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `pkgTypes` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `platform` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `podmanHost` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `qps` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `quiet` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `rawConfigScanners` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `redisCa` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `redisCert` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `redisKey` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `redisTls` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `registryToken` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `regoErrorLimit` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `rekorUrl` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `removedPkgs` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `renderCause` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `report` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `sbomSources` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `scanCache` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `scanners` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `secretConfig` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `server` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `severity` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `showSuppressed` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `skipCheckUpdate` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `skipDbUpdate` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `skipDirs` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `skipFiles` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `skipImages` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `skipJavaDbUpdate` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `skipVersionCheck` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `skipVexRepoUpdate` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `tableMode` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `tag` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `template` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `tfExcludeDownloadedModules` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `tfVars` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `timeout` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `token` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `tokenHeader` | `string` | No | `''` | Native value; empty omits the flag. Use environment variables for secrets. |
| `tolerations` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `traceRego` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `username` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `version` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `vex` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `vexRepo` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `vulnDb` | `string` | No | `''` | true/false; empty preserves native configuration. |
| `vulnSeveritySource` | `string` | No | `''` | Native value, CSV or JSON array. Use environment variables for secrets. |
| `options` | `multiLine` | No | `''` | JSON object with additional flags (camelCase or kebab-case). |
| `arguments` | `multiLine` | No | `''` | JSON array of additional positional arguments. |
