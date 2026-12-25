import { PI_VERSION } from '@piui/protocol';
import { describe, expect, it } from 'vitest';
import {
  PUBLIC_SESSION_VERSION,
  PublicModelRuntime,
  PublicSessionManager,
  PublicSettingsManager,
  assertPublicSdk,
  publicCreateAgentSessionFromServices,
  publicCreateAgentSessionRuntime,
  publicCreateAgentSessionServices,
  publicCreateToolDefinitions,
  publicSdkMetadata,
} from '../../src/pi/public-sdk';

describe('pinned public Pi SDK surface', () => {
  it('retains the exact version and package-root runtime factories', () => {
    expect(assertPublicSdk).not.toThrow();
    expect(publicSdkMetadata()).toMatchObject({ piVersion: PI_VERSION });
    expect(PUBLIC_SESSION_VERSION).toBeGreaterThan(0);
    for (const value of [
      PublicModelRuntime,
      PublicSessionManager,
      PublicSettingsManager,
      publicCreateAgentSessionFromServices,
      publicCreateAgentSessionRuntime,
      publicCreateAgentSessionServices,
      publicCreateToolDefinitions,
    ]) expect(value).toBeTypeOf('function');
  });
});
