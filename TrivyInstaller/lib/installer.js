'use strict';
const https = require('node:https');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { Transform } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const { setTimeout: delay } = require('node:timers/promises');
const { performance } = require('node:perf_hooks');
const { execute } = require('./cli');

const RELEASES = 'https://api.github.com/repos/aquasecurity/trivy/releases';
const MAX_REDIRECTS = 8;
function releaseName(version) {
  if (version === 'latest') return 'latest';
  const clean = version.replace(/^v/i, '');
  if (!/^\d+\.\d+\.\d+$/.test(clean)) throw new Error('version: use latest ou versão estável no formato X.Y.Z.');
  return `tags/v${clean}`;
}
function platformAsset(version, platform = process.platform, arch = process.arch) {
  const normalized = version.replace(/^v/, '');
  const osName = { linux: 'Linux', darwin: 'macOS', win32: 'windows' }[platform];
  const cpu = { x64: '64bit', arm64: 'ARM64' }[arch];
  if (!osName || !cpu || (platform === 'win32' && arch !== 'x64')) {
    throw new Error(`Sistema não suportado: ${platform}/${arch}. Use Linux, macOS (x64/arm64) ou Windows (x64).`);
  }
  return `trivy_${normalized}_${osName}-${cpu}.${platform === 'win32' ? 'zip' : 'tar.gz'}`;
}
function authorized(url) {
  const u = new URL(url);
  if (u.protocol !== 'https:' || u.username || u.password || !(
    u.hostname === 'github.com' || u.hostname === 'api.github.com' ||
    u.hostname.endsWith('.githubusercontent.com') || u.hostname === 'githubusercontent.com')) {
    throw new Error(`Destino HTTP não autorizado: ${u.hostname}`);
  }
  return u;
}
async function request(url, destination, maxBytes, redirects = 0) {
  if (redirects > MAX_REDIRECTS) throw new Error('Muitos redirecionamentos HTTP.');
  const u = authorized(url);
  const headers = { 'User-Agent': 'azure-pipelines-tasks-trivy/0.1.0', Accept: 'application/vnd.github+json' };
  if (u.hostname === 'api.github.com' && process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const res = await new Promise((resolve, reject) => {
    const req = https.get(u, { headers, timeout: 120000 }, resolve);
    req.on('timeout', () => req.destroy(new Error('Tempo limite de download excedido.')));
    req.once('error', reject);
  });
  if ([301, 302, 303, 307, 308].includes(res.statusCode)) {
    const location = res.headers.location;
    res.resume();
    if (!location) throw new Error('Redirecionamento sem URL.');
    return request(new URL(location, u).href, destination, maxBytes, redirects + 1);
  }
  if (res.statusCode !== 200) {
    const chunks = [];
    let size = 0;
    for await (const chunk of res) {
      size += chunk.length;
      if (size > 512) break;
      chunks.push(chunk);
    }
    throw new Error(`HTTP ${res.statusCode} ao obter recurso do GitHub. ${Buffer.concat(chunks).toString('utf8').slice(0, 160)}`);
  }
  let size = 0;
  if (!destination) {
    const chunks = [];
    for await (const chunk of res) {
      size += chunk.length;
      if (size > maxBytes) throw new Error('Resposta maior que o limite esperado.');
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  }
  const limiter = new Transform({
    transform(chunk, encoding, callback) {
      size += chunk.length;
      if (size > maxBytes) return callback(new Error('Download maior que o limite de segurança.'));
      callback(null, chunk);
    }
  });
  await pipeline(res, limiter, fs.createWriteStream(destination, { flags: 'wx' }));
  return destination;
}
async function getText(url, size = 5 * 1024 * 1024) { return (await request(url, null, size)).toString('utf8'); }
function parseChecksum(content, filename) {
  for (const line of content.split(/\r?\n/)) {
    const match = line.match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (match && match[2].trim() === filename) return match[1].toLowerCase();
  }
  throw new Error(`Checksum SHA-256 não encontrado para ${filename}.`);
}
async function sha256(file) {
  const hash = crypto.createHash('sha256');
  for await (const chunk of fs.createReadStream(file)) hash.update(chunk);
  return hash.digest('hex');
}
async function extract(archive, dest) {
  await fsp.mkdir(dest, { recursive: true });
  const bin = process.platform === 'win32' ? 'trivy.exe' : 'trivy';
  if (process.platform === 'win32') {
    const safeArchive = archive.replace(/'/g, "''");
    const safeDest = dest.replace(/'/g, "''");
    // Use the built-in .NET ZIP API instead of a potentially mismatched
    // Microsoft.PowerShell.Archive module. Extract only the expected root entry.
    const command = [
      "$ErrorActionPreference = 'Stop'",
      "$ProgressPreference = 'SilentlyContinue'",
      "Add-Type -AssemblyName System.IO.Compression.FileSystem",
      `$zip = [System.IO.Compression.ZipFile]::OpenRead('${safeArchive}')`,
      "try {",
      "  $entries = @($zip.Entries | Where-Object { $_.FullName -ceq 'trivy.exe' })",
      "  if ($entries.Count -ne 1) { throw 'Expected exactly one root trivy.exe entry' }",
      `  $destination = [System.IO.Path]::Combine('${safeDest}', 'trivy.exe')`,
      "  $source = $entries[0].Open()",
      "  try {",
      "    $file = [System.IO.File]::Open($destination, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)",
      "    try { $source.CopyTo($file) } finally { $file.Dispose() }",
      "  } finally { $source.Dispose() }",
      "} finally { $zip.Dispose() }"
    ].join('\n');
    const encoded = Buffer.from(command, 'utf16le').toString('base64');
    await execute('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded]);
  } else {
    await execute('tar', ['-xzf', archive, '-C', dest, bin]);
  }
  const extracted = path.join(dest, bin);
  if (!fs.existsSync(extracted)) throw new Error(`Executável ${bin} não encontrado no pacote.`);
  if (process.platform !== 'win32') await fsp.chmod(extracted, 0o755);
  return extracted;
}
async function verifiedCache(binary,marker) {
  try {
    if (!(await fsp.lstat(binary)).isFile() || !(await fsp.lstat(marker)).isFile()) return false;
    const expected=(await fsp.readFile(marker,'utf8')).trim();
    return /^[a-f0-9]{64}$/.test(expected) && await sha256(binary)===expected;
  } catch (error) { if(error.code==='ENOENT')return false;throw error; }
}
// mkdir is atomic on supported local filesystems. A lock is never stolen by
// timeout, PID or timestamp: a paused process or a remote host may still own it.
// The timeout fails closed, and a crash orphan requires deliberate cleanup.
async function withInstallLock(targetDir, action, settings = {}) {
  const timeoutMs = settings.timeoutMs ?? 15 * 60 * 1000;
  const pollMs = settings.pollMs ?? 500;
  if (!Number.isFinite(timeoutMs) || timeoutMs < 0 || !Number.isFinite(pollMs) || pollMs <= 0) {
    throw new Error('Invalid installation lock timeout or poll interval.');
  }
  const lock = targetDir + '.install-lock';
  await fsp.mkdir(path.dirname(targetDir), {recursive:true});
  const start = performance.now();
  let waiting = false;
  for (;;) {
    try {
      await fsp.mkdir(lock, {mode:0o700});
      break;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const entry = await fsp.lstat(lock).catch(e => {if(e.code === 'ENOENT') return null; throw e;});
      if (!entry) continue;
      if (!entry.isDirectory() || entry.isSymbolicLink()) throw new Error('Invalid Trivy installation lock: ' + lock);
      if (!waiting) {
        console.log('Aguardando lock de instalação do Trivy: ' + lock);
        waiting = true;
      }
      const remaining = timeoutMs - (performance.now() - start);
      if (remaining <= 0) {
        throw new Error('Timeout aguardando lock de instalação: ' + lock +
          '. Verifique owner.json e remova o lock manualmente somente se nenhuma instalação estiver ativa.');
      }
      await delay(Math.min(pollMs, remaining));
    }
  }
  const owner = path.join(lock,'owner.json');
  try {
    await fsp.writeFile(owner, JSON.stringify({pid:process.pid,hostname:os.hostname(),startedAt:new Date().toISOString()})+'\n', {flag:'wx',mode:0o600});
    return await action();
  } finally {
    // Only the acquiring process reaches this cleanup. Do not remove recursively:
    // unexpected files indicate an invalid lock requiring operator inspection.
    try { await fsp.unlink(owner); } catch(e) { if(e.code !== 'ENOENT') throw e; }
    await fsp.rmdir(lock);
  }
}
async function install(version, cacheRoot) {
  const release = JSON.parse(await getText(`${RELEASES}/${releaseName(version)}`));
  if (!/^v\d+\.\d+\.\d+$/.test(release.tag_name || '') || release.prerelease || release.draft) {
    throw new Error('Release não estável ou metadados inesperados do GitHub.');
  }
  const actual = release.tag_name.slice(1);
  const filename = platformAsset(actual);
  const checksumName = `trivy_${actual}_checksums.txt`;
  const asset = release.assets?.find(a => a.name === filename);
  const checksum = release.assets?.find(a => a.name === checksumName);
  if (!asset || !checksum) throw new Error(`Assets oficiais não encontrados: ${filename} ou ${checksumName}.`);
  const binary = process.platform === 'win32' ? 'trivy.exe' : 'trivy';
  const targetDir = path.join(cacheRoot, 'trivy', actual, `${process.platform}-${process.arch}`);
  const targetBin = path.join(targetDir, binary);
  return withInstallLock(targetDir, async () => {
  // Recheck inside the lock: another process may have completed installation.
  if (await verifiedCache(targetBin, path.join(targetDir, '.verified'))) {
    console.log(`Reutilizando Trivy ${actual} do cache do agente.`);
    return { version: actual, binary: targetBin, cached: true };
  }
  // Stage beside the final directory, so publication is a same-filesystem rename.
  const temp = await fsp.mkdtemp(path.join(path.dirname(targetDir), '.trivy-install-'));
  try {
    console.log(`Obtendo Trivy ${actual} (${process.platform}/${process.arch}) do GitHub Releases.`);
    const checksumText = await getText(checksum.browser_download_url);
    const expected = parseChecksum(checksumText, filename);
    const archive = path.join(temp, filename);
    await request(asset.browser_download_url, archive, 1024 * 1024 * 1024);
    const actualHash = await sha256(archive);
    if (actualHash !== expected) throw new Error(`SHA-256 inválido para ${filename}. Download rejeitado.`);
    console.log('Integridade SHA-256 verificada.');
    const staged = path.join(temp, 'staged');
    const stagedBin=await extract(archive, staged);
    if(!(await fsp.lstat(stagedBin)).isFile())throw Error('Invalid extracted executable');
    await fsp.writeFile(path.join(staged, '.verified'), (await sha256(stagedBin))+'\n');
    if (fs.existsSync(targetDir)) await fsp.rm(targetDir, { recursive: true, force: true });
    await fsp.rename(staged, targetDir);
    return { version: actual, binary: targetBin, cached: false };
  } finally { await fsp.rm(temp, { recursive: true, force: true }); }
  });
}
module.exports = { releaseName, platformAsset, parseChecksum, install, getText, verifiedCache, withInstallLock };
