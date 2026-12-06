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
const { execute, currentSignal, checkCancellation } = require('./cli');

const RELEASES = 'https://api.github.com/repos/aquasecurity/trivy/releases';
const MAX_REDIRECTS = 8;
function releaseName(version) {
  if (version === 'latest') return 'latest';
  const clean = version.replace(/^v/i, '');
  if (!/^\d+\.\d+\.\d+$/.test(clean)) throw new Error('version: use latest or a stable version in X.Y.Z format.');
  return `tags/v${clean}`;
}
function platformAsset(version, platform = process.platform, arch = process.arch) {
  const normalized = version.replace(/^v/, '');
  const osName = { linux: 'Linux', darwin: 'macOS', win32: 'windows' }[platform];
  const cpu = { x64: '64bit', arm64: 'ARM64' }[arch];
  if (!osName || !cpu || (platform === 'win32' && arch !== 'x64')) {
    throw new Error(`Unsupported platform: ${platform}/${arch}. Use Linux, macOS (x64/arm64) or Windows (x64).`);
  }
  return `trivy_${normalized}_${osName}-${cpu}.${platform === 'win32' ? 'zip' : 'tar.gz'}`;
}
function authorized(url) {
  const u = new URL(url);
  if (u.protocol !== 'https:' || u.username || u.password || !(
    u.hostname === 'github.com' || u.hostname === 'api.github.com' ||
    u.hostname.endsWith('.githubusercontent.com') || u.hostname === 'githubusercontent.com')) {
    throw new Error(`Unauthorized HTTP destination: ${u.hostname}`);
  }
  return u;
}
async function request(url, destination, maxBytes, redirects = 0) {
  if (redirects > MAX_REDIRECTS) throw new Error('Too many HTTP redirects.');
  const u = authorized(url);
  const headers = { 'User-Agent': 'azure-pipelines-tasks-trivy/0.1.0', Accept: 'application/vnd.github+json' };
  if (u.hostname === 'api.github.com' && process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const res = await new Promise((resolve, reject) => {
    const req = https.get(u, { headers, timeout: 120000, signal: currentSignal() }, resolve);
    req.on('timeout', () => req.destroy(new Error('Download timed out.')));
    req.once('error', reject);
  });
  if ([301, 302, 303, 307, 308].includes(res.statusCode)) {
    const location = res.headers.location;
    res.resume();
    if (!location) throw new Error('Redirect missing URL.');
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
    throw new Error(`HTTP ${res.statusCode} while fetching GitHub resource. ${Buffer.concat(chunks).toString('utf8').slice(0, 160)}`);
  }
  let size = 0;
  if (!destination) {
    const chunks = [];
    for await (const chunk of res) {
      size += chunk.length;
      if (size > maxBytes) throw new Error('Response exceeds the expected size limit.');
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  }
  const limiter = new Transform({
    transform(chunk, encoding, callback) {
      size += chunk.length;
      if (size > maxBytes) return callback(new Error('Download exceeds the safety limit.'));
      callback(null, chunk);
    }
  });
  await pipeline(res, limiter, fs.createWriteStream(destination, { flags: 'wx' }), {signal:currentSignal()});
  return destination;
}
async function getText(url, size = 5 * 1024 * 1024) { return (await request(url, null, size)).toString('utf8'); }
function parseChecksum(content, filename) {
  for (const line of content.split(/\r?\n/)) {
    const match = line.match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (match && match[2].trim() === filename) return match[1].toLowerCase();
  }
  throw new Error(`SHA-256 checksum not found for ${filename}.`);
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
  if (!fs.existsSync(extracted)) throw new Error(`Executable ${bin} not found in archive.`);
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
const LOCK_BUDGETS=Object.freeze({contentionMs:15*60*1000,permissionMs:2000,cleanupMs:2000,pollMs:500});
// Retry only transient Windows cleanup errors on paths owned by this process.
async function releaseOwnedPath(operation,filename,settings){
 const start=performance.now();
 const budget=settings.cleanupTimeoutMs??LOCK_BUDGETS.cleanupMs;
 for(;;){
  try{await operation(filename);return;}
  catch(error){
   if(error.code==='ENOENT')return;
   const remaining=budget-(performance.now()-start);
   if(process.platform!=='win32'||!['EPERM','EACCES','EBUSY'].includes(error.code)||remaining<=0)throw error;
   await delay(Math.min(settings.pollMs??LOCK_BUDGETS.pollMs,remaining));
  }
 }
}
async function withInstallLock(targetDir, action, settings = {}) {
  const timeoutMs = settings.timeoutMs ?? LOCK_BUDGETS.contentionMs;
  const pollMs = settings.pollMs ?? LOCK_BUDGETS.pollMs;
  if (!Number.isFinite(timeoutMs) || timeoutMs < 0 || !Number.isFinite(pollMs) || pollMs <= 0) {
    throw new Error('Invalid installation lock timeout or poll interval.');
  }
  const signal=currentSignal();
  checkCancellation(signal);
  const lock = targetDir + '.install-lock';
  await fsp.mkdir(path.dirname(targetDir), {recursive:true});
  const start = performance.now();
  let waiting = false;
  let deniedSince;
  for (;;) {
    checkCancellation(signal);
    try {
      await fsp.mkdir(lock, {mode:0o700});
      break;
    } catch (error) {
      // Windows can report EPERM while another process removes a directory.
      // A successful exclusive mkdir is still the ONLY way to acquire the lock.
      let denied = process.platform === 'win32' && error.code === 'EPERM';
      if (!denied && error.code !== 'EEXIST') throw error;
      let entry;
      let permissionError = error;
      try { entry = await fsp.lstat(lock); }
      catch (e) {
        if (e.code === 'ENOENT') entry = null;
        else if (process.platform === 'win32' && e.code === 'EPERM') {
          entry = null; denied = true; permissionError = e;
        } else throw e;
      }
      // If the directory cannot be observed, retry briefly for delete-pending
      // races, but propagate persistent permission failures instead of masking
      // them as ordinary lock contention. Never remove or steal a lock.
      if (!entry && denied) {
        const now = performance.now();
        deniedSince ??= now;
        const retry = Math.min(timeoutMs - (now - start), LOCK_BUDGETS.permissionMs - (now - deniedSince));
        if (retry <= 0) throw permissionError;
        await delay(Math.min(pollMs, retry),undefined,{signal});
        continue;
      }
      deniedSince = undefined;
      if (entry && (!entry.isDirectory() || entry.isSymbolicLink())) throw new Error('Invalid Trivy installation lock: ' + lock);
      if (!waiting) {
        console.log('Waiting for Trivy installation lock: ' + lock);
        waiting = true;
      }
      const remaining = timeoutMs - (performance.now() - start);
      if (remaining <= 0) {
        throw new Error('Timed out waiting for installation lock: ' + lock +
          '. Check owner.json and remove the lock manually only if no installation is active.');
      }
      await delay(Math.min(pollMs, remaining),undefined,{signal});
    }
  }
  const owner = path.join(lock,'owner.json');
  let primary;
  try {
    await fsp.writeFile(owner, JSON.stringify({pid:process.pid,hostname:os.hostname(),startedAt:new Date().toISOString()})+'\n', {flag:'wx',mode:0o600});
    checkCancellation(signal);
    return await action();
  } catch(error) { primary=error; throw error; } finally {
    // Only the acquiring process reaches this cleanup. Do not remove recursively:
    // unexpected files indicate an invalid lock requiring operator inspection.
    try {
      await releaseOwnedPath(fsp.unlink,owner,settings);
      await releaseOwnedPath(fsp.rmdir,lock,settings);
    } catch(error) {
      if(primary)throw new Error(primary.message+'; installation lock cleanup failed: '+error.message,{cause:primary});
      throw error;
    }
  }
}
async function install(version, cacheRoot) {
  const release = JSON.parse(await getText(`${RELEASES}/${releaseName(version)}`));
  if (!/^v\d+\.\d+\.\d+$/.test(release.tag_name || '') || release.prerelease || release.draft) {
    throw new Error('Unstable release or unexpected GitHub metadata.');
  }
  const actual = release.tag_name.slice(1);
  const filename = platformAsset(actual);
  const checksumName = `trivy_${actual}_checksums.txt`;
  const asset = release.assets?.find(a => a.name === filename);
  const checksum = release.assets?.find(a => a.name === checksumName);
  if (!asset || !checksum) throw new Error(`Official assets not found: ${filename} or ${checksumName}.`);
  const binary = process.platform === 'win32' ? 'trivy.exe' : 'trivy';
  const targetDir = path.join(cacheRoot, 'trivy', actual, `${process.platform}-${process.arch}`);
  const targetBin = path.join(targetDir, binary);
  return withInstallLock(targetDir, async () => {
  // Recheck inside the lock: another process may have completed installation.
  if (await verifiedCache(targetBin, path.join(targetDir, '.verified'))) {
    console.log(`Reusing Trivy ${actual} from the agent cache.`);
    return { version: actual, binary: targetBin, cached: true };
  }
  // Stage beside the final directory, so publication is a same-filesystem rename.
  const temp = await fsp.mkdtemp(path.join(path.dirname(targetDir), '.trivy-install-'));
  try {
    console.log(`Downloading Trivy ${actual} (${process.platform}/${process.arch}) from GitHub Releases.`);
    const checksumText = await getText(checksum.browser_download_url);
    const expected = parseChecksum(checksumText, filename);
    const archive = path.join(temp, filename);
    await request(asset.browser_download_url, archive, 1024 * 1024 * 1024);
    const actualHash = await sha256(archive);
    if (actualHash !== expected) throw new Error(`Invalid SHA-256 for ${filename}. Download rejected.`);
    console.log('SHA-256 integrity verified.');
    const staged = path.join(temp, 'staged');
    const stagedBin=await extract(archive, staged);
    if(!(await fsp.lstat(stagedBin)).isFile())throw Error('Invalid extracted executable');
    await fsp.writeFile(path.join(staged, '.verified'), (await sha256(stagedBin))+'\n');
    checkCancellation();
    if (fs.existsSync(targetDir)) await fsp.rm(targetDir, { recursive: true, force: true });
    await fsp.rename(staged, targetDir);
    return { version: actual, binary: targetBin, cached: false };
  } finally { await fsp.rm(temp, { recursive: true, force: true }); }
  });
}
module.exports = { LOCK_BUDGETS, releaseName, platformAsset, parseChecksum, install, getText, verifiedCache, withInstallLock };
