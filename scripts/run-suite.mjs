// Runs one named list of checks, stopping at the first failure.
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const cargoTest = 'cargo test --manifest-path src-tauri/Cargo.toml';

const suites = {
  protocol: [
    'pnpm --filter @piui/protocol test:fixtures',
    'pnpm test:protocol',
    `${cargoTest} --test protocol_fixtures --test protocol_limits --test stdout_contamination --test sequencing_resync`,
  ],
  security: [
    'pnpm exec vitest run tests/security src/security',
    `${cargoTest} credentials::import::tests`,
    `${cargoTest} diagnostics::redact::tests`,
    'pnpm exec playwright test tests/e2e/hostile-markdown.spec.ts',
  ],
  release: [
    'pnpm install --frozen-lockfile',
    'pnpm verify:static',
    'pnpm verify:production-build',
    'pnpm docs:check',
    'pnpm audit:dependencies',
    'pnpm test:unit',
    'pnpm test:components',
    'pnpm test:contract',
    'pnpm test:sidecar',
    'pnpm test:scripts',
    'pnpm test:protocol:all',
    'pnpm test:security',
    'pnpm stage:sidecar',
    'pnpm test:sidecar-routing',
    'pnpm test:native',
    'pnpm test:e2e',
    'pnpm test:a11y',
    'pnpm test:visual',
    'pnpm test:performance',
    'pnpm release:local',
  ],
};

const suite = suites[process.argv[2]];
if (!suite) throw new Error(`Choose a suite: ${Object.keys(suites).join(', ')}`);
for (const [index, line] of suite.entries()) {
  console.log(`[${index + 1}/${suite.length}] ${line}`);
  const [command, ...args] = line.split(' ');
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit' });
  if (result.error || result.status !== 0) throw new Error(`Failed: ${line}`);
}
console.log(`${process.argv[2]}: pass`);
