// Checks a built PIUI.app before anyone runs or ships it.
//
//   node scripts/inspect-bundle.mjs [path/to/PIUI.app]
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { basename, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { localReleasePaths } from './local-release-support.mjs';
import { NODE_PIN, sha256 } from './node-runtime.mjs';
import { describeFiles, readVerifiedManifest } from './sidecar-manifest.mjs';

const root = resolve(import.meta.dirname, '..');

const HOST = 'Contents/MacOS/piui';
const NODE = 'Contents/MacOS/piui-node';
const INFO = 'Contents/Info.plist';
const ICON = 'Contents/Resources/icon.icns';
const NOTICES = 'Contents/Resources/resources/THIRD-PARTY-NOTICES.txt';
const SBOM = 'Contents/Resources/resources/piui.cdx.json';
const SIDECAR = 'Contents/Resources/resources/sidecar';
const LAYOUT = [INFO, HOST, NODE, ICON, NOTICES, SBOM, 'Contents/_CodeSignature/CodeResources'];

const SECRET_FILE = /^(?:\.env(?:\..*)?|\.npmrc|\.netrc|\.git-credentials|auth\.json|credentials\.json|id_(?:rsa|ecdsa|ed25519)|.*\.(?:p12|pfx|pem|key|mobileprovision))$/i;
const SECRET_TEXT = /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:authorization|proxy-authorization)\s*:\s*(?:bearer|basic)\s+|\b(?:apple|github|npm|updater|openai|anthropic|aws|azure|google)[_-]+(?:api[_-]?key|token|password|secret|private[_-]?key)\s*[=:]\s*[^\s"']+/i;
const DEVELOPMENT_ENDPOINT = /https?:\/\/(?:127\.0\.0\.1|localhost):1420/i;
const MACH_O_MAGIC = new Set(['cffaedfe', 'cefaedfe', 'feedfacf', 'feedface', 'cafebabe', 'cafebabf']);

function run(command, args, input) {
  return spawnSync(command, args, { encoding: 'utf8', input, maxBuffer: 8 * 1024 * 1024 });
}

function parsePlist(input, label) {
  const { status, stdout } = run('/usr/bin/plutil', ['-convert', 'json', '-o', '-', '-'], input);
  if (status !== 0) throw new Error(`${label} is not a readable property list`);
  return JSON.parse(stdout);
}

/** Who signed a binary, whether it is hardened, and what it is entitled to do. */
function readSignature(path) {
  const details = run('/usr/bin/codesign', ['-dvv', path]).stderr;
  const entitlements = run('/usr/bin/codesign', ['-d', '--entitlements', '-', '--xml', path]).stdout;
  const team = details.match(/^TeamIdentifier=(.+)$/mu)?.[1];
  return {
    team: team === 'not set' ? undefined : team,
    hardened: /flags=0x[0-9a-f]+\([^)]*\bruntime\b[^)]*\)/u.test(details),
    entitlements: entitlements ? parsePlist(entitlements, basename(path)) : {},
  };
}

async function signatureProblems(app, nodeDigest) {
  const problems = [];
  const verified = run('/usr/bin/codesign', ['--verify', '--deep', '--strict', app]);
  if (verified.status !== 0) problems.push(`Code signature is not valid: ${verified.stderr.trim()}`);
  const declared = async (name) =>
    parsePlist(await readFile(resolve(root, 'src-tauri/entitlements', name), 'utf8'), name);
  const host = readSignature(resolve(app, HOST));
  const node = readSignature(resolve(app, NODE));
  const isOfficialNode = nodeDigest === NODE_PIN.executableSha256;

  if (!isDeepStrictEqual(host.entitlements, await declared('piui-app.plist'))) {
    problems.push(`${HOST} has unexpected entitlements`);
  }
  // Node keeps its publisher's signature in local builds. Once PIUI signs it, it
  // must carry only the entitlements declared here.
  if (!isOfficialNode && !isDeepStrictEqual(node.entitlements, await declared('piui-node.plist'))) {
    problems.push(`${NODE} has unexpected entitlements`);
  }
  if (host.team) {
    if (!host.hardened || !node.hardened) problems.push('A signed release needs the hardened runtime');
    if (node.team !== host.team) problems.push(`${NODE} is not signed by the release team`);
  }
  return { problems, signedBy: host.team ?? 'ad-hoc' };
}

/** Inspects the whole bundle and reports every problem at once. */
export async function inspectBundle(app) {
  const problems = [];
  const files = await describeFiles(app);
  const byPath = new Map(files.map((file) => [file.path, file]));
  const missing = LAYOUT.filter((path) => !byPath.has(path));
  if (missing.length) throw new Error(`Bundle is incomplete: ${missing.join(', ')}`);

  const manifest = await readVerifiedManifest(resolve(app, SIDECAR));
  const importer = JSON.parse(await readFile(resolve(root, 'sidecar/production/package.json'), 'utf8'));
  if (manifest.node !== NODE_PIN.version
    || manifest.piSdk !== importer.dependencies['@earendil-works/pi-coding-agent']) {
    problems.push('Sidecar was staged for different Node or Pi versions');
  }

  for (const { path } of files) {
    if (!LAYOUT.includes(path) && !path.startsWith(`${SIDECAR}/`)) problems.push(`Unexpected file: ${path}`);
    if (SECRET_FILE.test(basename(path))) problems.push(`Secret-bearing file name: ${path}`);
    const absolute = resolve(app, path);
    const bytes = await readFile(absolute);
    const text = bytes.toString('latin1');
    if (DEVELOPMENT_ENDPOINT.test(text)) problems.push(`Development endpoint: ${path}`);
    if (text.includes(root) || text.includes(`${homedir()}/`)) {
      problems.push(`Build machine path: ${path}`);
    }
    if (MACH_O_MAGIC.has(bytes.subarray(0, 4).toString('hex'))) {
      const architectures = run('/usr/bin/lipo', ['-archs', absolute]).stdout.trim();
      if (architectures !== 'arm64') problems.push(`Not arm64 only: ${path} (${architectures})`);
      if (path !== HOST && path !== NODE) problems.push(`Unexpected native code: ${path}`);
    } else if (!bytes.includes(0) && SECRET_TEXT.test(text)) {
      problems.push(`Credential-shaped text: ${path}`);
    }
  }

  const executables = run('/usr/bin/find', [app, '-type', 'f', '-perm', '+111']).stdout
    .split('\n').filter(Boolean).map((path) => path.slice(app.length + 1)).sort();
  if (!isDeepStrictEqual(executables, [HOST, NODE])) {
    problems.push(`Unexpected executables: ${executables.join(', ')}`);
  }

  const config = JSON.parse(await readFile(resolve(root, 'src-tauri/tauri.conf.json'), 'utf8'));
  const info = parsePlist(await readFile(resolve(app, INFO)), INFO);
  for (const [key, expected] of Object.entries({
    CFBundleExecutable: basename(HOST),
    CFBundleIconFile: basename(ICON),
    CFBundleIdentifier: config.identifier,
    CFBundleShortVersionString: config.version,
    LSMinimumSystemVersion: config.bundle.macOS.minimumSystemVersion,
  })) {
    if (info[key] !== expected) problems.push(`${INFO}: ${key} is ${info[key]}, expected ${expected}`);
  }
  for (const [path, source] of [
    [ICON, 'src-tauri/icons/icon.icns'],
    [NOTICES, 'src-tauri/resources/THIRD-PARTY-NOTICES.txt'],
    [SBOM, 'src-tauri/resources/piui.cdx.json'],
  ]) {
    if (byPath.get(path).sha256 !== sha256(await readFile(resolve(root, source)))) {
      problems.push(`${path} differs from ${source}`);
    }
  }

  const nodeVersion = run(resolve(app, NODE), ['--version']).stdout.trim();
  if (nodeVersion !== `v${NODE_PIN.version}`) problems.push(`Bundled Node reports ${nodeVersion}`);
  const signature = await signatureProblems(app, byPath.get(NODE).sha256);
  problems.push(...signature.problems);

  if (problems.length) throw new Error(`Bundle inspection failed:\n- ${problems.join('\n- ')}`);
  return {
    files: files.length,
    fingerprint: sha256(JSON.stringify(files)),
    sidecarFiles: manifest.files.length,
    signedBy: signature.signedBy,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const app = resolve(process.argv[2] ?? localReleasePaths(root).appPath);
  console.log(`Bundle inspection passed for ${app}`, await inspectBundle(app));
}
