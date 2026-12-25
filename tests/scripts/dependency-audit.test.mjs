import assert from 'node:assert/strict';
import test from 'node:test';
import { assertCargoAuditReport } from '../../scripts/check-cargo-audit.mjs';
import { listAdvisories } from '../../scripts/check-dependency-audit.mjs';

const clean = { critical: 0, high: 0, info: 0, low: 0, moderate: 0 };

test('the npm audit reports every advisory and trusts nothing it cannot read', () => {
  assert.deepEqual(listAdvisories({ advisories: {}, metadata: { vulnerabilities: clean } }), []);
  assert.deepEqual(
    listAdvisories({
      advisories: {
        1: {
          findings: [{ version: '1.0.0' }],
          module_name: 'example',
          severity: 'low',
          title: 'Example',
          url: 'https://example.test/1',
        },
      },
      metadata: { vulnerabilities: { ...clean, low: 1 } },
    }),
    ['low: example 1.0.0: Example (https://example.test/1)'],
  );
  for (const report of [
    { error: { code: 'ERR_PNPM_AUDIT_BAD_RESPONSE' } },
    { advisories: {}, metadata: { vulnerabilities: { ...clean, high: 1 } } },
    { advisories: {}, metadata: { vulnerabilities: clean }, muted: [{}] },
  ]) {
    assert.throws(() => listAdvisories(report));
  }
});

test('the Rust audit rejects vulnerabilities and unsound crates PIUI builds with', () => {
  const crate = { name: 'example', version: '1.0.0' };
  const base = {
    vulnerabilities: { found: false, count: 0, list: [] },
    warnings: {
      unmaintained: [{ advisory: { id: 'RUSTSEC-TEST-0001' }, package: crate }],
      unsound: [],
    },
  };
  const active = new Set(['example\u00001.0.0']);
  assert.equal(assertCargoAuditReport(base, active).targetActive.length, 1);
  assert.throws(
    () => assertCargoAuditReport({
      ...base,
      warnings: {
        ...base.warnings,
        unsound: [{ advisory: { id: 'RUSTSEC-TEST-0002' }, package: crate }],
      },
    }, active),
    /target-active unsound advisory/u,
  );
  assert.throws(
    () => assertCargoAuditReport({
      ...base,
      vulnerabilities: {
        found: true,
        count: 1,
        list: [{ advisory: { id: 'RUSTSEC-TEST-0003', title: 'Example' }, package: crate }],
      },
    }, active),
    /RUSTSEC-TEST-0003 in example 1\.0\.0/u,
  );
});
