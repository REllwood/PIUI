import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
// The Rust host only compiles with the interface and the sidecar in place, so a
// fresh checkout prepares them first.
const missing = (...paths) => paths.some((path) => !existsSync(resolve(root, path)));
const commands = [
  ...(missing('dist/index.html') ? [['pnpm', ['build']]] : []),
  ...(missing(
    'src-tauri/binaries/piui-node-aarch64-apple-darwin',
    'src-tauri/resources/sidecar/manifest.json',
  ) ? [['pnpm', ['stage:sidecar']]] : []),
  ['node', ['scripts/check-format.mjs']],
  ['node', ['scripts/check-boundaries.mjs']],
  ['pnpm', ['exec', 'tsc', '--noEmit']],
  ['pnpm', ['--filter', '@piui/sidecar', 'build']],
  ['cargo', ['fmt', '--manifest-path', 'src-tauri/Cargo.toml', '--', '--check']],
  ['cargo', ['clippy', '--manifest-path', 'src-tauri/Cargo.toml', '--all-targets', '--', '-D', 'warnings']],
];

for (const [command, args] of commands) {
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit', env: process.env });
  if (result.status !== 0) process.exit(result.status ?? 1);
}
process.stdout.write('Static verification passed.\n');
