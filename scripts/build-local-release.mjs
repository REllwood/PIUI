// Builds PIUI.app for this Mac, inspects it, launches it once away from real
// PIUI data and records the result. Nothing is uploaded or published.
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { rename, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { inspectBundle } from './inspect-bundle.mjs';
import { launchOnce, localReleasePaths, replaceDirectory } from './local-release-support.mjs';

const root = resolve(import.meta.dirname, '..');
const paths = localReleasePaths(root);

function run(command, ...args) {
  console.log(`${command} ${args.join(' ')}`);
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit' });
  if (result.error || result.status !== 0) throw new Error(`${command} ${args.join(' ')} failed`);
}

// Clear the previous evidence first, so a failed run cannot leave a stale pass.
await replaceDirectory(paths.evidenceRoot);
if (existsSync(paths.appPath)) {
  await replaceDirectory(paths.previousRoot);
  await rename(paths.appPath, paths.previousAppPath);
}

run('pnpm', 'stage:sidecar');
run('pnpm', 'release:metadata');
run('pnpm', 'tauri', 'build', '--target', 'aarch64-apple-darwin', '--bundles', 'app');
// Without a signing identity Tauri leaves the bundle unsealed, so seal it for
// local use. Node keeps its publisher's signature.
if (spawnSync('/usr/bin/codesign', ['--verify', '--strict', paths.appPath]).status !== 0) {
  run('/usr/bin/codesign', '--force', '--sign', '-', '--timestamp=none', paths.appPath);
}

const inspection = await inspectBundle(paths.appPath);
await launchOnce(paths.appPath, paths.runtimeRoot);
await writeFile(
  paths.evidencePath,
  `${JSON.stringify({ appPath: paths.appPath, ...inspection, launch: 'pass' }, null, 2)}\n`,
);
console.log(`Local release passed: ${paths.appPath}\nEvidence: ${paths.evidencePath}`);
