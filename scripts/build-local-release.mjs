// Builds PIUI.app for this Mac, inspects it, launches it once away from real
// PIUI data and records the result. Nothing is uploaded or published.
//
// Set PIUI_SIGNING_IDENTITY to a Developer ID Application identity to sign the
// app for distribution. Without it the app only suits this Mac.
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { rename, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { inspectBundle } from './inspect-bundle.mjs';
import { launchOnce, localReleasePaths, replaceDirectory } from './local-release-support.mjs';

const root = resolve(import.meta.dirname, '..');
const paths = localReleasePaths(root);

const identity = process.env.PIUI_SIGNING_IDENTITY;
// Rust keeps source paths in its error messages, and those name the person building.
const environment = {
  ...process.env,
  RUSTFLAGS: `${process.env.RUSTFLAGS ?? ''} --remap-path-prefix=${homedir()}=/build`.trim(),
};
// This script signs, so Tauri must not sign first with other entitlements.
delete environment.APPLE_SIGNING_IDENTITY;

function run(command, ...args) {
  console.log(`${command} ${args.join(' ')}`);
  const result = spawnSync(command, args, { cwd: root, env: environment, stdio: 'inherit' });
  if (result.error || result.status !== 0) throw new Error(`${command} ${args.join(' ')} failed`);
}

function sign(path, entitlements) {
  const options = identity ? ['--options', 'runtime', '--timestamp'] : ['--timestamp=none'];
  run(
    '/usr/bin/codesign', '--force', '--sign', identity ?? '-', ...options,
    '--entitlements', resolve(root, 'src-tauri/entitlements', entitlements), path,
  );
}

/** Signs from the inside out. A local build keeps the signature Node's publisher gave it. */
function signApp(app) {
  if (identity) sign(resolve(app, 'Contents/MacOS/piui-node'), 'piui-node.plist');
  sign(app, 'piui-app.plist');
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
signApp(paths.appPath);

const inspection = await inspectBundle(paths.appPath);
await launchOnce(paths.appPath, paths.runtimeRoot);
await writeFile(
  paths.evidencePath,
  `${JSON.stringify({ appPath: paths.appPath, ...inspection, launch: 'pass' }, null, 2)}\n`,
);
console.log(`Local release passed: ${paths.appPath}\nEvidence: ${paths.evidencePath}`);
