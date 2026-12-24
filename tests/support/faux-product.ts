import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import type { ProtocolEnvelope } from '@piui/protocol';
import {
  HostRequestClient,
  type CohortApprovalRequestPayload,
} from '../../sidecar/src/bridge/host-requests.js';
import { SidecarRouter } from '../../sidecar/src/bridge/router.js';
import type { AdapterTurnEvent, PiAdapterOptions } from '../../sidecar/src/pi/adapter.js';
import { publicFauxProvider } from '../../sidecar/src/pi/ai-public-sdk.js';
import { PiSdkAdapter } from '../../sidecar/src/pi/pi-sdk-adapter.js';
import { ProductRuntime } from '../../sidecar/src/pi/product-router.js';

// Drives real Pi turns through ProductRuntime -> PiSdkAdapter with pi-ai's
// faux provider standing in for the model. Credentials and approvals travel
// through the real HostRequestClient, answered by a scripted fake Rust host.

export const PROVIDER = 'piui-e2e-provider';
export const MODEL = 'piui-e2e-model';
export const THINKING_MODEL = 'piui-e2e-thinking-model';
export const workspaceId = `workspace-${'e'.repeat(32)}`;

type Deferred = { promise: Promise<void>; resolve(): void };
export function deferred(): Deferred {
  let resolve!: () => void;
  const promise = new Promise<void>((settle) => {
    resolve = settle;
  });
  return { promise, resolve };
}

function hex(value: number): string {
  return value.toString(16).padStart(32, '0');
}

/** Answers the sidecar's private host requests the way Rust would. */
export class ScriptedHost {
  readonly approvals: CohortApprovalRequestPayload[] = [];
  readonly methods: string[] = [];
  readonly client: HostRequestClient;
  /** Stands in for the Keychain. */
  readonly credentials = new Map<string, Record<string, unknown>>();
  #sequence = 1;

  constructor() {
    this.client = new HostRequestClient({
      router: new SidecarRouter(),
      write: (envelope) => {
        // Reply asynchronously, as the real pipe does.
        setImmediate(() => this.#respond(envelope));
      },
    });
  }

  #respond(request: ProtocolEnvelope): void {
    if (request.kind !== 'host-request') return;
    const payload = request.payload as Record<string, unknown>;
    const method = String(payload.method);
    this.methods.push(method);
    const count = this.#sequence++;
    const base = {
      version: 1 as const,
      kind: 'host-response' as const,
      id: `host-response-${count}`,
      correlationId: request.id,
      sequence: count,
    };
    if (method === 'credential.list') {
      const entries = [...this.credentials].map(([providerId, { type }]) => ({ providerId, type }));
      this.client.consume({ ...base, payload: { entries } });
    } else if (method === 'credential.get') {
      const credential = this.credentials.get(String(payload.providerId));
      this.client.consume({
        ...base,
        payload: credential ? { found: true, credential } : { found: false },
      });
    } else if (method === 'credential.set') {
      this.credentials.set(
        String(payload.providerId),
        payload.credential as Record<string, unknown>,
      );
      this.client.consume({ ...base, payload: { stored: true } });
    } else if (method === 'credential.remove') {
      this.credentials.delete(String(payload.providerId));
      this.client.consume({ ...base, payload: { removed: true } });
    } else if (method === 'approval.request') {
      const approval = payload as unknown as CohortApprovalRequestPayload;
      this.approvals.push(approval);
      const index = this.approvals.length;
      this.client.consume({
        ...base,
        decisionId: `decision-${hex(index)}`,
        payload: {
          schemaVersion: 2,
          method: 'approval.resolve',
          approvalId: `approval-${hex(index)}`,
          transactionId: `transaction-${hex(index)}`,
          invocationId: approval.invocationId,
          toolCallId: approval.toolCallId,
          inputDigest: approval.inputDigest,
          cohortDigest: approval.cohort.cohortDigest,
          decision: 'approved',
          scopeIds: [`scope-${hex(index)}`],
        },
      });
    } else if (method === 'approval.ready') {
      this.client.consume({
        ...base,
        payload: {
          schemaVersion: 2,
          method: 'approval.ready-ack',
          invocationId: payload.invocationId,
          accepted: true,
        },
      });
    } else if (method === 'approval.abandon') {
      this.client.consume({
        ...base,
        payload: {
          schemaVersion: 2,
          method: 'approval.abandon-ack',
          cohortDigest: payload.cohortDigest,
          cancelled: true,
        },
      });
    }
  }
}

let requestNumber = 0;
export function productRequest(payload: Record<string, unknown>): ProtocolEnvelope {
  requestNumber += 1;
  return {
    version: 1,
    kind: 'request',
    id: `rust-product-e2e-${requestNumber}`,
    sequence: requestNumber,
    payload,
  };
}

export function turnRequest(sessionId: string, generation: number, text: string): ProtocolEnvelope {
  requestNumber += 1;
  return {
    version: 1,
    kind: 'request',
    id: `web-e2e-turn-${requestNumber}`,
    sequence: requestNumber,
    payload: {
      method: 'product.turn.start',
      schemaVersion: 1,
      sessionId,
      generation,
      text,
      retryPrevious: false,
      attachments: [],
    },
  };
}

export async function collect(stream: AsyncIterable<AdapterTurnEvent>): Promise<AdapterTurnEvent[]> {
  const events: AdapterTurnEvent[] = [];
  for await (const event of stream) events.push(event);
  return events;
}

export function streamedText(events: readonly AdapterTurnEvent[]): string {
  return events
    .filter((event) => event.type === 'text')
    .map((event) => event.text)
    .join('');
}

export type Session = { id: string; generation: number; writable: boolean };

/** Sends one product request about a session and returns the reply payload. */
export function callSession<T>(
  product: ProductRuntime,
  session: Session,
  method: string,
  payload: Record<string, unknown> = {},
): Promise<T> {
  return product.handle(
    productRequest({
      method,
      schemaVersion: 1,
      sessionId: session.id,
      expectedGeneration: session.generation,
      ...payload,
    }),
  ) as Promise<T>;
}

export function runTurn(
  product: ProductRuntime,
  session: Session,
  text: string,
): Promise<AdapterTurnEvent[]> {
  return collect(
    product.stream(
      turnRequest(session.id, session.generation, text),
      new AbortController().signal,
    ),
  );
}

export function fauxProduct() {
  const faux = publicFauxProvider({
    api: 'piui-e2e-api',
    provider: PROVIDER,
    models: [
      {
        id: MODEL,
        name: 'PIUI end-to-end model',
        reasoning: false,
        input: ['text'],
        contextWindow: 200_000,
        maxTokens: 4_096,
      },
      {
        id: THINKING_MODEL,
        name: 'PIUI end-to-end reasoning model',
        reasoning: true,
        input: ['text'],
        contextWindow: 200_000,
        maxTokens: 4_096,
      },
    ],
    tokenSize: { min: 3, max: 3 },
  });
  const host = new ScriptedHost();
  const product = new ProductRuntime(host.client, 1, (options) =>
    PiSdkAdapter.create({
      ...options,
      allowModelNetwork: false,
      prepareModelRuntime: async (modelRuntime) => {
        modelRuntime.registerNativeProvider(faux.provider);
        // Registering starts a refresh in the background. Settle it here, because
        // Pi answers from the last finished one while another is in flight.
        await modelRuntime.refresh({ allowNetwork: false });
      },
    }),
  );
  return { faux, host, product };
}

export async function workspace(root: string): Promise<{ workspacePath: string; agentDir: string }> {
  const workspacePath = join(root, 'workspace');
  const agentDir = join(root, 'agent');
  await mkdir(workspacePath);
  await mkdir(agentDir);
  return { workspacePath, agentDir };
}

export async function createSession(
  product: ProductRuntime,
  workspacePath: string,
  agentDir: string,
  modelId = MODEL,
): Promise<Session> {
  const created = (await product.handle(
    productRequest({
      method: 'product.session.create',
      schemaVersion: 1,
      workspaceId,
      workspaceRevision: 1,
      workspacePath,
      agentDir,
      title: 'End to end',
      providerId: PROVIDER,
      modelId,
    }),
  )) as { session: Session };
  return created.session;
}
