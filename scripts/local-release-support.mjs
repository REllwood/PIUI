import { spawnSync } from 'node:child_process';
import { mkdir, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';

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
