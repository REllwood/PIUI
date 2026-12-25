import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmod, cp, copyFile, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test, { after, before } from 'node:test';
import { inspectBundle } from '../../scripts/inspect-bundle.mjs';
import { NODE_PIN } from '../../scripts/node-runtime.mjs';
import { describeFiles } from '../../scripts/sidecar-manifest.mjs';

const root = resolve(import.meta.dirname, '../..');
const readRepository = (path) => readFile(resolve(root, path), 'utf8');
let workspace;
let template;

function run(command, ...args) {
  const result = spawnSync(command, args, { encoding: 'utf8' });
  assert.equal(result.status, 0, `${command}: ${result.stderr}`);
}

function compile(output, architecture = 'arm64') {
  const source = join(workspace, 'stub.c');
  run('/usr/bin/clang', '-arch', architecture, source, '-o', output);
}

function seal(app, { nodeEntitlements = 'piui-node.plist' } = {}) {
  const entitlements = resolve(root, 'src-tauri/entitlements', nodeEntitlements);
  run('/usr/bin/codesign', '--force', '--sign', '-', '--entitlements', entitlements,
    join(app, 'Contents/MacOS/piui-node'));
  run('/usr/bin/codesign', '--force', '--sign', '-', app);
}

async function writeManifest(app) {
  const sidecar = join(app, 'Contents/Resources/resources/sidecar');
  const importer = JSON.parse(await readRepository('sidecar/production/package.json'));
  await rm(join(sidecar, 'manifest.json'), { force: true });
  await writeFile(join(sidecar, 'manifest.json'), JSON.stringify({
    node: NODE_PIN.version,
    piSdk: importer.dependencies['@earendil-works/pi-coding-agent'],
    closure: 'isolated-v1',
    files: await describeFiles(sidecar),
  }));
}

before(async () => {
  workspace = await realpath(await mkdtemp(join(tmpdir(), 'piui-bundle-')));
  await writeFile(
    join(workspace, 'stub.c'),
    `#include <stdio.h>\nint main(void) { puts("v${NODE_PIN.version}"); }\n`,
  );
  template = join(workspace, 'PIUI.app');
  const contents = join(template, 'Contents');
  const sidecar = join(contents, 'Resources/resources/sidecar');
  await mkdir(join(contents, 'MacOS'), { recursive: true });
  await mkdir(join(sidecar, 'dist'), { recursive: true });
  compile(join(contents, 'MacOS/piui'));
  compile(join(contents, 'MacOS/piui-node'));
  await writeFile(join(sidecar, 'dist/index.js'), 'export {};\n');
  await writeManifest(template);
  for (const [source, destination] of [
    ['icons/icon.icns', 'icon.icns'],
    ['resources/THIRD-PARTY-NOTICES.txt', 'resources/THIRD-PARTY-NOTICES.txt'],
    ['resources/piui.cdx.json', 'resources/piui.cdx.json'],
  ]) {
    await copyFile(resolve(root, 'src-tauri', source), join(contents, 'Resources', destination));
  }
  const config = JSON.parse(await readRepository('src-tauri/tauri.conf.json'));
  await writeFile(join(contents, 'Info.plist'), JSON.stringify({
    CFBundleExecutable: 'piui',
    CFBundleIconFile: 'icon.icns',
    CFBundleIdentifier: config.identifier,
    CFBundlePackageType: 'APPL',
    CFBundleShortVersionString: config.version,
    LSMinimumSystemVersion: config.bundle.macOS.minimumSystemVersion,
  }));
  run('/usr/bin/plutil', '-convert', 'xml1', join(contents, 'Info.plist'));
  seal(template);
});

after(() => rm(workspace, { recursive: true, force: true }));

/** A sealed copy of the good bundle, changed and then resealed. */
async function bundle(t, change, sealOptions) {
  const app = join(await mkdtemp(join(workspace, 'case-')), 'PIUI.app');
  t.after(() => rm(dirname(app), { recursive: true, force: true }));
  await cp(template, app, { recursive: true });
  await change(join(app, 'Contents'), app);
  if (sealOptions !== false) seal(app, sealOptions);
  return app;
}

test('a complete sealed arm64 bundle passes', async (t) => {
  const report = await inspectBundle(await bundle(t, () => undefined));
  assert.equal(report.signedBy, 'ad-hoc');
  assert.equal(report.sidecarFiles, 1);
  assert.match(report.fingerprint, /^[0-9a-f]{64}$/u);
});

for (const [label, change, expected, sealOptions] of [
  ['a missing executable', (contents) => rm(join(contents, 'Resources/icon.icns')), /incomplete: .*icon\.icns/u],
  ['an extra file', (contents) => writeFile(join(contents, 'Resources/notes.txt'), 'x'), /Unexpected file: .*notes\.txt/u],
  ['an altered sidecar file', (contents) => writeFile(join(contents, 'Resources/resources/sidecar/dist/index.js'), 'altered'), /do not match their manifest/u],
  ['a secrets file', async (contents, app) => {
    await writeFile(join(contents, 'Resources/resources/sidecar/dist/.env'), 'x');
    await writeManifest(app);
  }, /Secret-bearing file name: .*\.env/u],
  ['credential text', async (contents, app) => {
    await writeFile(join(contents, 'Resources/resources/sidecar/dist/index.js'), 'OPENAI_API_KEY=example');
    await writeManifest(app);
  }, /Credential-shaped text/u],
  ['a development endpoint', async (contents, app) => {
    await writeFile(join(contents, 'Resources/resources/sidecar/dist/index.js'), 'fetch("http://127.0.0.1:1420")');
    await writeManifest(app);
  }, /Development endpoint/u],
  ['a build machine path', async (contents, app) => {
    await writeFile(join(contents, 'Resources/resources/sidecar/dist/index.js'), `// ${root}/src`);
    await writeManifest(app);
  }, /Build machine path/u],
  ['a path in the home folder of whoever built it', async (contents, app) => {
    await writeFile(join(contents, 'Resources/resources/sidecar/dist/index.js'), `// ${homedir()}/.cargo/registry`);
    await writeManifest(app);
  }, /Build machine path/u],
  ['a native module', async (contents, app) => {
    const module = join(contents, 'Resources/resources/sidecar/dist/module.node');
    compile(module);
    await chmod(module, 0o644);
    await writeManifest(app);
  }, /Unexpected native code: .*sidecar\/dist\/module\.node/u],
  ['an Intel executable', (contents) => compile(join(contents, 'MacOS/piui'), 'x86_64'), /Not arm64 only: Contents\/MacOS\/piui \(x86_64\)/u],
  ['a third executable', async (contents, app) => {
    compile(join(contents, 'Resources/resources/sidecar/dist/tool'));
    await writeManifest(app);
  }, /Unexpected executables: .*sidecar\/dist\/tool/u],
  ['a different icon', (contents) => writeFile(join(contents, 'Resources/icon.icns'), 'x'), /icon\.icns differs/u],
  ['extra Node entitlements', () => undefined, /piui-node has unexpected entitlements/u, { nodeEntitlements: 'piui-app.plist' }],
  ['a change after sealing', (contents) => writeFile(join(contents, 'Info.plist'), 'x'), /not a readable property list|signature is not valid/u, false],
]) {
  test(`${label} is rejected`, async (t) => {
    await assert.rejects(inspectBundle(await bundle(t, change, sealOptions)), expected);
  });
}
