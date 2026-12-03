'use strict';
const os = require('node:os');
const path = require('node:path');
const ado = require('./lib/ado');
const { install } = require('./lib/installer');
const { probeVersion, versionBanner } = require('./lib/cli');

async function main() {
  try {
    const version = ado.input('version', 'latest');
    const cacheRoot = process.env.AGENT_TOOLSDIRECTORY || process.env.RUNNER_TOOL_CACHE ||
      path.join(os.homedir(), '.trivy-task-tools');
    const result = await install(version, cacheRoot);
    const binary = path.resolve(result.binary);
    const actual = probeVersion(binary, ['--version'], {expected:result.version});
    console.log(versionBanner([['Trivy Version',actual],['Trivy Path',binary]]));
    ado.prependPath(path.dirname(binary));
    ado.setVariable('TRIVY_PATH', binary);
    ado.setVariable('TRIVY_VERSION', result.version);
    ado.complete(`Trivy ${result.version} is available for subsequent tasks in this job.`);
  } catch (err) { ado.failed(err); }
}
if (require.main === module) main();
module.exports = { main };
