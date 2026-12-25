// The one place the protocol, Pi and Node versions are written down. The Rust
// host reads the same file through src-tauri/build.rs, and so do the scripts.
import versions from '../schema/runtime-versions.json' with { type: 'json' };

export const PROTOCOL_VERSION: number = versions.protocol;
export const PI_VERSION: string = versions.pi;
export const NODE_VERSION: string = versions.node;
