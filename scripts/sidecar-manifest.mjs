import { readFile, readdir } from 'node:fs/promises';
import { relative, resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { sha256 } from './node-runtime.mjs';

/** Every file below a directory, in byte order, with its size and digest. */
export async function describeFiles(directory) {
  const paths = [];
  for (const entry of await readdir(directory, { recursive: true, withFileTypes: true })) {
    const path = relative(directory, resolve(entry.parentPath, entry.name));
    if (entry.isFile()) paths.push(path);
    else if (!entry.isDirectory()) throw new Error(`Link or special file in the sidecar: ${path}`);
  }
  paths.sort((left, right) => Buffer.compare(Buffer.from(left), Buffer.from(right)));
  const files = [];
  for (const path of paths) {
    const bytes = await readFile(resolve(directory, path));
    files.push({ path, bytes: bytes.length, sha256: sha256(bytes) });
  }
  return files;
}

/** Reads a staged sidecar's manifest and checks that it describes the tree exactly. */
export async function readVerifiedManifest(directory) {
  const manifest = JSON.parse(await readFile(resolve(directory, 'manifest.json'), 'utf8'));
  const files = (await describeFiles(directory)).filter(({ path }) => path !== 'manifest.json');
  if (!isDeepStrictEqual(files, manifest.files)) {
    throw new Error('Sidecar files do not match their manifest');
  }
  return manifest;
}
