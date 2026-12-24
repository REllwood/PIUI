// Builds the sidecar and stages it, with its production dependencies only, where
// Tauri bundles it. The staged tree replaces the previous one in a single rename.
import { spawnSync } from 'node:child_process';
import {
  chmod, cp, lstat, mkdir, mkdtemp, readFile, readdir, rename, rm, writeFile,
} from 'node:fs/promises';
import { dirname, relative, resolve } from 'node:path';
import { NODE_PIN } from './node-runtime.mjs';
import { isPrunedFromClosure } from './sidecar-closure-policy.mjs';
import { describeFiles } from './sidecar-manifest.mjs';

const root = resolve(import.meta.dirname, '..');
const output = resolve(root, 'src-tauri/resources/sidecar');
const cache = resolve(root, '.cache');
const importer = resolve(root, 'sidecar/production');
const protocol = resolve(root, 'packages/protocol');
const compiled = resolve(root, 'sidecar/dist');

function run(command, ...args) {
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit' });
  if (result.error || result.status !== 0) {
    throw new Error(`${command} ${args.join(' ')} failed`, { cause: result.error });
  }
}

const readJson = async (path) => JSON.parse(await readFile(path, 'utf8'));
const writeJson = (path, value) => writeFile(path, `${JSON.stringify(value, null, 2)}\n`);

async function prune(directory, boundary = directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = resolve(directory, entry.name);
    if (isPrunedFromClosure(relative(boundary, path), entry.isDirectory())) {
      await rm(path, { recursive: true });
    } else if (entry.isDirectory()) {
      await prune(path, boundary);
    }
  }
}

// The compiler never deletes old output, so a clean build keeps the closure
// free of files whose source has since been removed.
for (const directory of [compiled, resolve(protocol, 'dist')]) {
  await rm(directory, { recursive: true, force: true });
}
run('pnpm', '--filter', '@piui/sidecar', 'build');
await mkdir(cache, { recursive: true });
const workspace = await mkdtemp(resolve(cache, 'sidecar-stage-'));
try {
  const staged = resolve(workspace, 'sidecar');
  await cp(importer, staged, { recursive: true });
  // Copied rather than linked, so nothing here shares bytes with the pnpm store.
  run(
    'pnpm', '--dir', staged, '--config.node-linker=hoisted', '--config.package-import-method=copy',
    'install', '--prod', '--ignore-workspace', '--frozen-lockfile', '--ignore-scripts',
  );

  const { name, version, type, main } = await readJson(resolve(protocol, 'package.json'));
  const stagedProtocol = resolve(staged, 'node_modules/@piui/protocol');
  await cp(compiled, resolve(staged, 'dist'), { recursive: true });
  await cp(resolve(protocol, 'dist'), resolve(stagedProtocol, 'dist'), { recursive: true });
  await cp(resolve(protocol, 'schema'), resolve(stagedProtocol, 'schema'), { recursive: true });
  await writeJson(resolve(stagedProtocol, 'package.json'), {
    name,
    version,
    type,
    main,
    exports: { '.': './dist/index.js', './codec': './dist/codec.js' },
  });
  const packageJson = await readJson(resolve(staged, 'package.json'));
  packageJson.dependencies[name] = version;
  await writeJson(resolve(staged, 'package.json'), packageJson);
  await prune(staged);

  const files = await describeFiles(staged);
  // Pi is only ever loaded by the bundled Node, so nothing here needs to run.
  for (const { path } of files) await chmod(resolve(staged, path), 0o644);
  await writeJson(resolve(staged, 'manifest.json'), {
    node: NODE_PIN.version,
    piSdk: packageJson.dependencies['@earendil-works/pi-coding-agent'],
    closure: 'isolated-v1',
    files,
  });

  await mkdir(dirname(output), { recursive: true });
  if (await lstat(output).catch(() => undefined)) {
    // Closures staged by earlier versions are read-only, which blocks the rename.
    run('/bin/chmod', '-R', 'u+w', output);
    await rename(output, resolve(workspace, 'previous'));
  }
  await rename(staged, output);
  console.log(`Staged ${files.length} sidecar files in ${relative(root, output)}`);
} finally {
  await rm(workspace, { recursive: true, force: true });
}
