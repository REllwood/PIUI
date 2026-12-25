// Drives the staged sidecar over its real pipes. `product.auth.start` streams, so
// it must end in a stream event: a plain response would leave sign-in waiting
// forever. A repeated request must replay that ending without running again.
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createInterface } from 'node:readline';
import { resolve } from 'node:path';
import { NODE_RUNTIME_PATH } from './node-runtime.mjs';

const sidecar = resolve(import.meta.dirname, '../src-tauri/resources/sidecar');
const home = await mkdtemp(resolve(tmpdir(), 'piui-sidecar-routing-'));
const runtime = spawn(NODE_RUNTIME_PATH, [resolve(sidecar, 'dist/index.js')], {
  cwd: sidecar,
  env: {
    HOME: home,
    NODE_ENV: 'production',
    PATH: '/usr/bin:/bin',
    PIUI_DESKTOP_VERSION: '0.1.0',
    PIUI_HANDSHAKE_NONCE: 'sidecar-routing-00000001',
    PI_OFFLINE: '1',
  },
  stdio: ['pipe', 'pipe', 'pipe'],
});
const request = {
  version: 1,
  kind: 'request',
  id: 'web-sidecar-routing-0001',
  sequence: 1,
  payload: {
    method: 'product.auth.start',
    schemaVersion: 1,
    providerId: 'not-a-provider',
    authMethod: 'subscription',
  },
};
const credentialAnswers = { 'credential.list': { entries: [] }, 'credential.get': { found: false } };
const send = (envelope) => runtime.stdin.write(`${JSON.stringify(envelope)}\n`);
const replies = [];
let hostRequests = 0;
let hostRequestsBeforeReplay;
let diagnostics = '';
runtime.stderr.setEncoding('utf8').on('data', (chunk) => { diagnostics += chunk; });

const finished = new Promise((settle, fail) => {
  setTimeout(() => fail(new Error('Sidecar routing timed out')), 10_000).unref();
  runtime.once('error', fail);
  runtime.once('exit', (code) => fail(new Error(`Sidecar exited early with code ${code}`)));
  createInterface({ input: runtime.stdout }).on('line', (line) => {
    const envelope = JSON.parse(line);
    if (envelope.kind === 'handshake') {
      send(request);
    } else if (envelope.kind === 'host-request') {
      hostRequests += 1;
      send({
        version: 1,
        kind: 'host-response',
        id: `host-sidecar-routing-${hostRequests}`,
        correlationId: envelope.id,
        sequence: hostRequests,
        payload: credentialAnswers[envelope.payload.method],
      });
    } else if (envelope.correlationId === request.id
      && (envelope.kind === 'response' || envelope.payload.terminal)) {
      replies.push(envelope);
      if (replies.length === 2) return settle();
      hostRequestsBeforeReplay = hostRequests;
      // The decoder forgets a finished request on the next turn of its loop.
      setTimeout(() => send(request), 25);
    }
    return undefined;
  });
});

try {
  await finished;
} finally {
  runtime.removeAllListeners('exit');
  runtime.kill('SIGKILL');
  await rm(home, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
}
for (const { kind, payload } of replies) {
  if (kind !== 'event' || payload.eventType !== 'stream.failed' || typeof payload.code !== 'string') {
    throw new Error(`Sign-in did not end in a stream event: ${JSON.stringify(replies)}`);
  }
}
if (hostRequests !== hostRequestsBeforeReplay) throw new Error('A replayed request ran again');
if (diagnostics) throw new Error(`Unexpected sidecar diagnostics: ${diagnostics.slice(0, 200)}`);
console.log(`Sidecar routing passed: ${replies[0].payload.code}, replayed once`);
