// Checks the README and changelog for broken links, spelling and claims PIUI
// cannot make yet.
import { readFile, stat } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const unsupportedClaims = [
  /public updates? (?:are|is) enabled/iu,
  /(?:is|has been) notarised/iu,
  /Developer ID signed(?: release)? is available/iu,
];
const australianSpelling = {
  authorization: 'authorisation',
  behavior: 'behaviour',
  color: 'colour',
  initialization: 'initialisation',
  license: 'licence',
};
const scripts = JSON.parse(await readFile(resolve(root, 'package.json'), 'utf8')).scripts;
const builtIn = new Set(['exec', 'install']);
const problems = [];

for (const file of ['README.md', 'CHANGELOG.md']) {
  const text = await readFile(resolve(root, file), 'utf8');
  for (const claim of unsupportedClaims) {
    if (claim.test(text)) problems.push(`${file}: unsupported release claim ${claim}`);
  }
  for (const [, target] of text.matchAll(/(?:\]\(|(?:src|srcset|href)=")([^)"#\s]+)/gu)) {
    if (/^(?:https?:|mailto:)/u.test(target)) continue;
    await stat(resolve(root, decodeURI(target))).catch(() => problems.push(`${file}: broken link ${target}`));
  }
  // CSS names such as prefers-color-scheme keep their official spelling.
  const prose = text.replaceAll('prefers-color-scheme', '');
  for (const [american, australian] of Object.entries(australianSpelling)) {
    if (new RegExp(`\\b${american}\\b`, 'iu').test(prose)) {
      problems.push(`${file}: use Australian English "${australian}"`);
    }
  }
  for (const [, command] of text.matchAll(/\bpnpm ([a-z][a-z0-9:-]*)/gu)) {
    if (!scripts[command] && !builtIn.has(command)) problems.push(`${file}: no such script pnpm ${command}`);
  }
}

if (problems.length) {
  console.error(problems.join('\n'));
  process.exitCode = 1;
} else {
  console.log('README and changelog checks passed.');
}
