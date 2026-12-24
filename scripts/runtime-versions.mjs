import { readFileSync } from 'node:fs';

/** The protocol, Pi and Node versions, shared with the sidecar and the Rust host. */
export const runtimeVersions = Object.freeze(JSON.parse(readFileSync(
  new URL('../packages/protocol/schema/runtime-versions.json', import.meta.url),
  'utf8',
)));

/** Official download of the pinned Node runtime, authenticated by size and digest. */
export const nodeRuntimePin = Object.freeze(JSON.parse(readFileSync(
  new URL('./node-checksums.json', import.meta.url),
  'utf8',
))[runtimeVersions.node]?.['darwin-arm64']);
