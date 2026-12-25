import { spawn, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

/**
 * One fixed location per output. Each run overwrites the evidence, replaces the
 * single retained previous bundle and reuses the bundle folder Tauri writes to,
 * so repeated local releases never accumulate copies.
 */
export function localReleasePaths(root, environment = process.env) {
  const target = environment.CARGO_TARGET_DIR ?? resolve(root, 'src-tauri/target');
  const evidenceRoot = resolve(root, '.build/evidence/release-local');
  const previousRoot = resolve(root, '.build/release-local-previous');
  return Object.freeze({
    appPath: resolve(target, 'aarch64-apple-darwin/release/bundle/macos/PIUI.app'),
    evidencePath: resolve(evidenceRoot, 'release-evidence.json'),
    evidenceRoot,
    previousAppPath: resolve(previousRoot, 'PIUI.app'),
    previousRoot,
    runtimeRoot: resolve(root, '.build/release-local-runtime'),
  });
}

/**
 * The environment for a smoke launch. HOME points into the throwaway runtime
 * folder, so the run cannot read or change real PIUI data, and provider keys or
 * loader variables from the developer shell stay behind.
 */
export function localReleaseLaunchEnvironment(environment, runtimeRoot) {
  const launch = { HOME: runtimeRoot, PATH: '/usr/bin:/bin:/usr/sbin:/sbin' };
  for (const key of ['LANG', 'LC_ALL', 'LOGNAME', 'TMPDIR', 'USER', '__CF_USER_TEXT_ENCODING']) {
    if (typeof environment[key] === 'string') launch[key] = environment[key];
  }
  return launch;
}

/** Empties a fixed output folder, including read-only folders inside bundles. */
export async function replaceDirectory(path) {
  if (existsSync(path)) spawnSync('/bin/chmod', ['-RP', 'u+rwX', path]);
  await rm(path, { force: true, recursive: true });
  await mkdir(path, { recursive: true, mode: 0o700 });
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
export async function launchOnce(appPath, runtimeRoot) {
  await replaceDirectory(runtimeRoot);
  const dataRoot = resolve(runtimeRoot, 'Library/Application Support/au.com.piui.desktop');
  await mkdir(dataRoot, { recursive: true });
  await writeFile(resolve(dataRoot, 'application-data-v1.json'), JSON.stringify(applicationData));
  const app = spawn(resolve(appPath, 'Contents/MacOS/piui'), [], {
    cwd: runtimeRoot,
    env: localReleaseLaunchEnvironment(process.env, runtimeRoot),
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
  // The helper notices that the app has gone and leaves on its own.
  const deadline = Date.now() + 5_000;
  while (true) {
    const survivors = spawnSync('/bin/ps', ['-axo', 'command='], { encoding: 'utf8' }).stdout
      .split('\n').filter((line) => line.includes(`${appPath}/Contents/`));
    if (!survivors.length) return;
    if (Date.now() > deadline) throw new Error(`Processes outlived the app:\n${survivors.join('\n')}`);
    await sleep(100);
  }
}
