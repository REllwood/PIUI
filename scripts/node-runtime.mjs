import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const readJson = (path) =>
  JSON.parse(readFileSync(resolve(import.meta.dirname, path), 'utf8'));

/** The protocol, Pi and Node versions, shared with the sidecar and the Rust host. */
export const runtimeVersions = readJson('../packages/protocol/schema/runtime-versions.json');
const version = runtimeVersions.node;

/** The one Node release PIUI bundles, with the digests its bytes must match. */
export const NODE_PIN = Object.freeze({
  version,
  ...readJson('node-checksums.json')[version]['darwin-arm64'],
});

export const NODE_RUNTIME_PATH = resolve(
  import.meta.dirname,
  '../src-tauri/binaries/piui-node-aarch64-apple-darwin',
);

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
