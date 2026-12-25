import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';

const scripts = resolve(import.meta.dirname, '../../scripts');
const name = 'node-v0.0.1-darwin-arm64';
const executable = '#!/bin/sh\necho fixture\n';
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');

async function checkout(t, pins = {}) {
  const root = await mkdtemp(join(tmpdir(), 'piui-node-runtime-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, 'scripts'));
  await mkdir(join(root, name, 'bin'), { recursive: true });
  await mkdir(join(root, '.cache/node-runtime'), { recursive: true });
  for (const script of ['fetch-node-runtime.mjs', 'node-runtime.mjs']) {
    await copyFile(join(scripts, script), join(root, 'scripts', script));
  }
  await writeFile(join(root, name, 'bin/node'), executable);
  const archive = join(root, '.cache/node-runtime', `${name}.tar.gz`);
  assert.equal(spawnSync('/usr/bin/tar', ['-czf', archive, '-C', root, name]).status, 0);
  const versions = join(root, 'packages/protocol/schema');
  await mkdir(versions, { recursive: true });
  await writeFile(join(versions, 'runtime-versions.json'), JSON.stringify({ node: '0.0.1' }));
  await writeFile(join(root, 'scripts/node-checksums.json'), JSON.stringify({
    '0.0.1': {
      'darwin-arm64': {
        archive: `${name}.tar.gz`,
        sha256: digest(await readFile(archive)),
        executableSha256: digest(executable),
        ...pins,
      },
    },
  }));
  return {
    archive,
    output: join(root, 'src-tauri/binaries/piui-node-aarch64-apple-darwin'),
    run: () => spawnSync(process.execPath, [join(root, 'scripts/fetch-node-runtime.mjs')], {
      encoding: 'utf8',
    }),
  };
}

test('the pinned runtime is installed once and then reused', async (t) => {
  const { archive, output, run } = await checkout(t);
  assert.equal(run().status, 0);
  assert.equal(await readFile(output, 'utf8'), executable);
  assert.equal((await stat(output)).mode & 0o777, 0o755);
  await rm(archive);
  assert.equal(run().status, 0, 'a verified runtime needs neither the archive nor the network');
});

test('an altered runtime is replaced from the pinned archive', async (t) => {
  const { output, run } = await checkout(t);
  assert.equal(run().status, 0);
  await writeFile(output, 'altered\n');
  assert.equal(run().status, 0);
  assert.equal(await readFile(output, 'utf8'), executable);
});

for (const [label, pins] of [
  ['archive', { sha256: '0'.repeat(64) }],
  ['executable', { executableSha256: '0'.repeat(64) }],
]) {
  test(`an unexpected ${label} digest installs nothing`, async (t) => {
    const { output, run } = await checkout(t, pins);
    const result = run();
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /checksum mismatch/u);
    await assert.rejects(stat(output), { code: 'ENOENT' });
  });
}
