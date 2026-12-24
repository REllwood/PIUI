// Builds PIUI.app for this Mac, inspects it, launches it once away from real
// PIUI data and records the result. Nothing is uploaded or published.
import { spawn, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, rename, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { inspectBundle } from './inspect-bundle.mjs';
import {
  localReleaseLaunchEnvironment,
  localReleasePaths,
  replaceDirectory,
} from './local-release-support.mjs';

const root = resolve(import.meta.dirname, '..');
const paths = localReleasePaths(root);

function run(command, ...args) {
  console.log(`${command} ${args.join(' ')}`);
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit' });
  if (result.error || result.status !== 0) throw new Error(`${command} ${args.join(' ')} failed`);
}

// Setup counts as finished, so the app opens its workspace and starts the helper.
const applicationData = {
  version: 1,
  preferences: {
    theme: 'system',
    advancedMode: false,
    increasedContrast: false,
    reduceTransparency: false,
    reduceMotion: false,
    accessibleTranscript: false,
  },
  onboarding: {
    completedSteps: ['welcome', 'check', 'import', 'connect', 'project', 'ready'],
    finished: true,
  },
  recentWorkspaces: [],
  window: null,
};

/** Starts the app and waits for its bundled helper to report that it is ready. */
async function launchOnce() {
  await replaceDirectory(paths.runtimeRoot);
  const dataRoot = resolve(paths.runtimeRoot, 'Library/Application Support/au.com.piui.desktop');
  await mkdir(dataRoot, { recursive: true });
  await writeFile(resolve(dataRoot, 'application-data-v1.json'), JSON.stringify(applicationData));
  const app = spawn(resolve(paths.appPath, 'Contents/MacOS/piui'), [], {
    cwd: paths.runtimeRoot,
    env: localReleaseLaunchEnvironment(process.env, paths.runtimeRoot),
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  const exited = new Promise((settle) => app.once('exit', settle));
  let output = '';
  const ready = new Promise((settle) => {
    app.stderr.setEncoding('utf8').on('data', (chunk) => {
      output += chunk;
      if (output.includes('PIUI_SIDECAR_READY')) settle(true);
    });
  });
  const isReady = await Promise.race([ready, exited.then(() => false), sleep(30_000, false)]);
  app.kill('SIGTERM');
  if (await Promise.race([exited.then(() => false), sleep(8_000, true)])) {
    app.kill('SIGKILL');
    throw new Error('The app did not quit when asked');
  }
  if (!isReady) throw new Error(`The app launched but its helper never became ready:\n${output}`);
  const survivors = spawnSync('/bin/ps', ['-axo', 'command='], { encoding: 'utf8' }).stdout
    .split('\n').filter((line) => line.includes(`${paths.appPath}/Contents/`));
  if (survivors.length) throw new Error(`Processes outlived the app:\n${survivors.join('\n')}`);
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
await launchOnce();
await writeFile(
  paths.evidencePath,
  `${JSON.stringify({ appPath: paths.appPath, ...inspection, launch: 'pass' }, null, 2)}\n`,
);
console.log(`Local release passed: ${paths.appPath}\nEvidence: ${paths.evidencePath}`);
