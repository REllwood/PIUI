import assert from 'node:assert/strict';
import test from 'node:test';
import {
  isForbiddenDocumentationPath,
  isPrunedFromClosure,
} from '../../scripts/sidecar-closure-policy.mjs';

const documentationNames = [
  'README',
  'CHANGELOG-v2',
  'HISTORY_2024',
  'CONTRIBUTING notes',
  'CODE_OF_CONDUCT',
  'SECURITY',
];

test('documentation is recognised at the closure and package roots', () => {
  for (const path of [
    'docs/guide.js',
    'node_modules/@scope/package/EXAMPLES/demo.js',
    'node_modules/proper-lockfile/node_modules/retry/example/README.md',
    'node_modules/outer/node_modules/@nested/package/Tests/canary.js',
    'node_modules/package/opslevel.yaml',
    'node_modules/package/runtime-notes.mdx',
    ...documentationNames.flatMap((name) => [
      `node_modules/package/${name}`,
      `node_modules/package/${name}.md`,
    ]),
  ]) {
    assert.equal(isForbiddenDocumentationPath(path), true, path);
  }
});

test('runtime files that only look like documentation are kept', () => {
  for (const path of [
    'dist/pi/trust-loader-project-thread.js',
    'node_modules/proper-lockfile/node_modules/retry/index.js',
    'node_modules/@scope/package/dist/runtime.js',
    'node_modules/package/documentation/runtime.json',
    'node_modules/package/example-runtime.js',
    'node_modules/package/package.json',
    'node_modules/package/LICENSE.md',
    'node_modules/package/NOTICE.rst',
    'node_modules/package/CHANGELOG.txt',
    'node_modules/@earendil-works/pi-coding-agent/dist/utils/changelog.js',
    'node_modules/yaml/dist/doc/directives.js',
    'node_modules/yaml/dist/doc/Document.js',
    'node_modules/package/dist/test/runtime.js',
    'node_modules/@scope/package/lib/examples/runtime.json',
    'node_modules/@earendil-works/pi-coding-agent/dist/modes/interactive/theme/dark.json',
    'node_modules/package/README.js',
    'node_modules/package/SECURITY.json',
  ]) {
    assert.equal(isForbiddenDocumentationPath(path), false, path);
    assert.equal(isPrunedFromClosure(path, false), false, path);
  }
});

test('development files and terminal native modules are pruned', () => {
  for (const [path, isDirectory] of [
    ['node_modules/.bin', true],
    ['node_modules/@types', true],
    ['node_modules/@mariozechner/clipboard-darwin-x64', true],
    ['node_modules/@mariozechner/clipboard-linux-arm64-gnu', true],
    ['node_modules/@mariozechner/clipboard-darwin-arm64', true],
    ['node_modules/@earendil-works/pi-tui/native', true],
    ['node_modules/@earendil-works/pi-tui/native/darwin/prebuilds/darwin-arm64', true],
    ['node_modules/package/docs', true],
    ['node_modules/package/index.d.ts', false],
    ['node_modules/package/index.d.mts', false],
    ['node_modules/package/source.ts', false],
    ['node_modules/package/index.js.map', false],
    ['node_modules/package/.DS_Store', false],
    ['node_modules/package/.eslintrc.json', false],
    ['pnpm-lock.yaml', false],
  ]) {
    assert.equal(isPrunedFromClosure(path, isDirectory), true, path);
  }
  for (const [path, isDirectory] of [
    ['node_modules/@mariozechner/clipboard', true],
    ['node_modules/@earendil-works/pi-tui/dist', true],
    ['node_modules/@earendil-works/pi-tui/dist/native-platform.js', false],
    ['node_modules/package/dist', true],
    ['node_modules/package/index.js', false],
    ['node_modules/package/LICENSE', false],
  ]) {
    assert.equal(isPrunedFromClosure(path, isDirectory), false, path);
  }
});
