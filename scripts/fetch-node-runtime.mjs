// Puts the pinned official Node runtime where Tauri bundles it. The archive and
// the executable must both match node-checksums.json, or nothing is installed.
import { spawnSync } from 'node:child_process';
import { chmod, mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { arch, platform } from 'node:os';
import { dirname, resolve } from 'node:path';
import { NODE_PIN, NODE_RUNTIME_PATH, sha256 } from './node-runtime.mjs';

if (platform() !== 'darwin' || arch() !== 'arm64') {
  throw new Error('PIUI bundles Node for Apple Silicon macOS only');
}
const cachedArchive = resolve(import.meta.dirname, '../.cache/node-runtime', NODE_PIN.archive);

async function readIfPresent(path) {
  try {
    return await readFile(path);
  } catch (error) {
    if (error?.code === 'ENOENT') return undefined;
    throw error;
  }
}

function assertDigest(bytes, expected, label) {
  const actual = sha256(bytes);
  if (actual !== expected) throw new Error(`${label} checksum mismatch: ${actual}`);
  return bytes;
}

async function writeAtomically(path, bytes, mode) {
  await mkdir(dirname(path), { recursive: true });
  const partial = `${path}.partial`;
  await writeFile(partial, bytes);
  await chmod(partial, mode);
  await rename(partial, path);
}

async function pinnedArchive() {
  const cached = await readIfPresent(cachedArchive);
  if (cached) return assertDigest(cached, NODE_PIN.sha256, `Cached ${NODE_PIN.archive}`);
  const response = await fetch(`https://nodejs.org/dist/v${NODE_PIN.version}/${NODE_PIN.archive}`, {
    redirect: 'error',
    signal: AbortSignal.timeout(300_000),
  });
  if (!response.ok) throw new Error(`Node download failed with ${response.status}`);
  const bytes = Buffer.from(await response.arrayBuffer());
  assertDigest(bytes, NODE_PIN.sha256, `Downloaded ${NODE_PIN.archive}`);
  await writeAtomically(cachedArchive, bytes, 0o644);
  return bytes;
}

const installed = await readIfPresent(NODE_RUNTIME_PATH);
if (!installed || sha256(installed) !== NODE_PIN.executableSha256) {
  const member = `${NODE_PIN.archive.replace(/\.tar\.gz$/u, '')}/bin/node`;
  const unpacked = spawnSync('/usr/bin/tar', ['-xzOf', '-', member], {
    input: await pinnedArchive(),
    maxBuffer: 256 * 1024 * 1024,
  });
  if (unpacked.error || unpacked.status !== 0) {
    throw new Error(`Node archive extraction failed: ${unpacked.error ?? unpacked.stderr}`);
  }
  assertDigest(unpacked.stdout, NODE_PIN.executableSha256, 'Extracted Node executable');
  await writeAtomically(NODE_RUNTIME_PATH, unpacked.stdout, 0o755);
}
console.log(`Bundled Node v${NODE_PIN.version} is ready (${NODE_PIN.executableSha256})`);
