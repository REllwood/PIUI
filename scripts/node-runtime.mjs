import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const checksums = JSON.parse(
  readFileSync(resolve(import.meta.dirname, 'node-checksums.json'), 'utf8'),
);
const [version] = Object.keys(checksums);

/** The one Node release PIUI bundles, with the digests its bytes must match. */
export const NODE_PIN = Object.freeze({ version, ...checksums[version]['darwin-arm64'] });

export const NODE_RUNTIME_PATH = resolve(
  import.meta.dirname,
  '../src-tauri/binaries/piui-node-aarch64-apple-darwin',
);

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
