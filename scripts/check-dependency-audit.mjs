// Fails on any known npm advisory. There is no exception list on purpose: raise
// the affected version, or override it in package.json.
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

/** Describes every advisory in a `pnpm audit --json` report. */
export function listAdvisories(report) {
  if (typeof report?.metadata?.vulnerabilities !== 'object' || typeof report.advisories !== 'object') {
    throw new Error('The npm registry did not return an audit report');
  }
  if (report.muted?.length) throw new Error('Audit exceptions are not allowed');
  const advisories = Object.values(report.advisories);
  const counted = Object.values(report.metadata.vulnerabilities).reduce((sum, count) => sum + count, 0);
  if (counted > 0 && advisories.length === 0) throw new Error('The audit report is inconsistent');
  return advisories.map(({ module_name, severity, title, url, findings }) => {
    const versions = [...new Set(findings.map((finding) => finding.version))].join(', ');
    return `${severity}: ${module_name} ${versions}: ${title} (${url})`;
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { stdout, stderr } = spawnSync('pnpm', ['audit', '--json'], {
    cwd: resolve(import.meta.dirname, '..'),
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
  let report;
  try {
    report = JSON.parse(stdout);
  } catch {
    throw new Error(`pnpm audit did not complete: ${stderr || stdout}`);
  }
  const advisories = listAdvisories(report);
  if (advisories.length) {
    console.error(`${advisories.length} npm advisories:\n${advisories.sort().join('\n')}`);
    process.exitCode = 1;
  } else {
    console.log('npm audit passed with no advisories.');
  }
}
