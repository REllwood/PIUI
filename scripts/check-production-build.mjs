// Builds the interface and checks that development-only code stayed out of it.
import { spawnSync } from 'node:child_process';
import { readFile, readdir } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const build = spawnSync('pnpm', ['build'], { cwd: root, stdio: 'inherit' });
if (build.error || build.status !== 0) throw new Error('The interface did not build');

const developmentOnly = /Fixture(?:Production|Onboarding|Markdown)|data-test-fixture|__PIUI_[A-Z_]+__|127\.0\.0\.1:1420/u;
const dist = resolve(root, 'dist');
const leaked = [];
const files = (await readdir(dist, { recursive: true, withFileTypes: true }))
  .filter((entry) => entry.isFile())
  .map((entry) => resolve(entry.parentPath, entry.name));
for (const file of files) {
  const match = developmentOnly.exec(`${file.slice(dist.length)}\n${await readFile(file, 'utf8')}`);
  if (match) leaked.push(`${file.slice(dist.length + 1)}: ${match[0]}`);
}
if (leaked.length) throw new Error(`Development code in the production build:\n${leaked.join('\n')}`);
console.log(`Production build verified: ${files.length} files, no development code.`);
