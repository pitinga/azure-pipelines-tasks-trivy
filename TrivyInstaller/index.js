'use strict';
const os = require('node:os');
const path = require('node:path');
const ado = require('./lib/ado');
const { install } = require('./lib/installer');
const { probeVersion, versionBanner, execute } = require('./lib/cli');

// Use the native database update policy and keep the database separate from binary versions.
async function prepareDatabase(binary, cacheRoot, run = execute, env = process.env) {
  const directory = path.resolve(cacheRoot, 'pitinga-scanner-cache', 'trivy');
  for (const flag of ['--download-db-only', '--download-java-db-only']) {
    await run(binary, ['image', '--cache-dir', directory, '--cache-backend', 'memory', '--skip-db-update=false', '--skip-java-db-update=false', '--timeout', '10m', flag], { env });
  }
  return directory;
}

async function main() {
  try {
    ado.setVariable('PITINGA_TRIVY_DB_DIR', '');
    const version = ado.input('version', 'latest');
    const cacheRoot = process.env.AGENT_TOOLSDIRECTORY || process.env.RUNNER_TOOL_CACHE ||
      path.join(os.homedir(), '.trivy-task-tools');
    const result = await install(version, cacheRoot);
    const binary = path.resolve(result.binary);
    const actual = await probeVersion(binary, ['--version'], {expected:result.version});
    console.log(versionBanner([['Trivy Version',actual],['Trivy Path',binary]]));
    ado.prependPath(path.dirname(binary));
    ado.setVariable('TRIVY_PATH', binary);
    ado.setVariable('TRIVY_VERSION', result.version);
    if (ado.flag('prepareDatabase', true)) {
      const database = await prepareDatabase(binary, cacheRoot);
      console.log('Prepared agent-local Trivy database cache: ' + database);
      ado.setVariable('PITINGA_TRIVY_DB_DIR', database);
    }
    ado.complete(`Trivy ${result.version} is available for subsequent tasks in this job.`);
  } catch (err) { ado.failed(err); }
}
if(require.main===module)require('./lib/cli').runTask(main);
module.exports = { main, prepareDatabase };
