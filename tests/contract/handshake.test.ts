import { NODE_VERSION, PI_VERSION, PROTOCOL_VERSION } from '@piui/protocol';
import { describe, expect, it } from 'vitest';
import {
  createHandshake,
  validateHandshake,
  REQUIRED_CAPABILITIES,
} from '../../sidecar/src/bridge/handshake';

const expected = {
  nonce: '0123456789abcdef',
  desktopVersion: '0.1.0',
  protocolVersion: PROTOCOL_VERSION,
  nodeVersion: NODE_VERSION,
  piVersion: PI_VERSION,
  architecture: 'arm64',
  capabilities: REQUIRED_CAPABILITIES,
} as const;

describe('version and capability handshake', () => {
  it('accepts the pinned matrix and required capability subset', () => {
    const message = createHandshake({
      ...expected,
      capabilities: [...expected.capabilities, 'future-capability'],
    });
    expect(() => validateHandshake(message, expected)).not.toThrow();
  });

  for (const [name, changed] of [
    ['nonce', { nonce: 'altered-nonce' }],
    ['protocol', { protocolVersion: PROTOCOL_VERSION + 1 }],
    ['Pi', { piVersion: `${PI_VERSION}0` }],
    ['Node', { nodeVersion: '23.0.0' }],
    ['architecture', { architecture: 'x64' }],
    ['desktop', { desktopVersion: '9.9.9' }],
  ] as const) {
    it(`rejects an altered ${name} without reflecting details`, () => {
      const message = createHandshake({ ...expected, ...changed });
      expect(() => validateHandshake(message, expected)).toThrow('incompatible-sidecar');
    });
  }

  it('rejects a missing required capability', () => {
    const capabilities = expected.capabilities.filter((capability) => capability !== 'host-credentials');
    const message = createHandshake({ ...expected, capabilities });
    expect(() => validateHandshake(message, expected)).toThrow('incompatible-sidecar');
  });
});
