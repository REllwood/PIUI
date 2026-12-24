// Checks the staged sidecar: the tree matches its manifest, holds what Pi needs
// at runtime and nothing it does not, and starts under the bundled Node.
import { spawnSync } from 'node:child_process';
import { readFile, readdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { NODE_PIN, NODE_RUNTIME_PATH } from './node-runtime.mjs';
import { isForbiddenDocumentationPath, isPrunedFromClosure } from './sidecar-closure-policy.mjs';
import { readVerifiedManifest } from './sidecar-manifest.mjs';

const root = resolve(import.meta.dirname, '..');
const sidecar = resolve(root, 'src-tauri/resources/sidecar');
const manifest = await readVerifiedManifest(sidecar);
const paths = manifest.files.map((entry) => entry.path);

const required = [
  'dist/index.js',
  'dist/pi/trust-gate.js',
  'dist/pi/trust-loader.js',
  'dist/pi/trust-loader-worker.js',
  'dist/pi/trust-loader-executor.js',
  'dist/pi/trust-loader-project-thread.js',
  'node_modules/@piui/protocol/dist/codec.js',
  'node_modules/@piui/protocol/schema/envelope.schema.json',
  'node_modules/@earendil-works/pi-coding-agent/dist/index.js',
  'node_modules/@earendil-works/pi-coding-agent/dist/utils/changelog.js',
  'node_modules/yaml/dist/doc/directives.js',
  'node_modules/yaml/dist/doc/Document.js',
  'node_modules/@earendil-works/pi-coding-agent/dist/modes/interactive/theme/theme-schema.json',
  'node_modules/@earendil-works/pi-coding-agent/dist/modes/interactive/theme/light.json',
  'node_modules/@earendil-works/pi-coding-agent/dist/modes/interactive/theme/dark.json',
];
const missing = required.filter((path) => !paths.includes(path));
if (missing.length) throw new Error(`Sidecar is missing runtime files: ${missing.join(', ')}`);

const interfaceOnlyPackage =
  /^node_modules\/(?:@tauri-apps|@testing-library|@types|@vitejs|react(?:-[a-z-]+)?|tailwindcss|typescript|vite|vitest)\//;
const unexpected = paths.filter((path) => isPrunedFromClosure(path, false)
  || isForbiddenDocumentationPath(path)
  || interfaceOnlyPackage.test(path));
if (unexpected.length) {
  throw new Error(`Sidecar holds files it should not: ${unexpected.slice(0, 10).join(', ')}`);
}

const executables = spawnSync('/usr/bin/find', [sidecar, '-type', 'f', '-perm', '+111'], {
  encoding: 'utf8',
}).stdout;
if (executables) throw new Error(`Sidecar files must not be executable:\n${executables}`);

const roots = (await readdir(sidecar)).sort();
if (roots.join(',') !== 'dist,manifest.json,node_modules,package.json') {
  throw new Error(`Unexpected sidecar contents: ${roots.join(', ')}`);
}
const { dependencies } = JSON.parse(await readFile(resolve(sidecar, 'package.json'), 'utf8'));
if (Object.keys(dependencies).sort().join(',')
  !== '@earendil-works/pi-ai,@earendil-works/pi-coding-agent,@piui/protocol,ajv') {
  throw new Error(`Unexpected sidecar dependencies: ${Object.keys(dependencies).join(', ')}`);
}

const runtime = spawnSync(NODE_RUNTIME_PATH, [resolve(sidecar, 'dist/index.js')], {
  cwd: sidecar,
  encoding: 'utf8',
  env: { NODE_ENV: 'production' },
  input: '',
});
if (runtime.status !== 0 || runtime.stderr !== '') {
  throw new Error(`Sidecar did not start: status=${runtime.status}, stderr=${runtime.stderr.slice(0, 300)}`);
}
const lines = runtime.stdout.trim().split('\n');
if (lines.length !== 1) throw new Error('Sidecar wrote more than its handshake to stdout');
const handshake = JSON.parse(lines[0]);
if (handshake.kind !== 'handshake'
  || handshake.payload.nodeVersion !== NODE_PIN.version
  || handshake.payload.piVersion !== manifest.piSdk) {
  throw new Error(`Sidecar handshake does not match the pinned versions: ${lines[0]}`);
}
console.log(`Sidecar closure verified: ${paths.length} files, handshake passed`);
