import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { AdapterTurnEvent } from '../src/pi/adapter.js';
import { PiSdkAdapter } from '../src/pi/pi-sdk-adapter.js';
import { turnFailureCode } from '../src/pi/turn-failures.js';

// Pi reports a refused request as an ordinary assistant message, so only the
// real Pi in front of a real HTTP server shows whether PIUI notices it.
type Reply = (response: ServerResponse) => void;

const refuse = (status: number, message: string, type = 'error'): Reply => (response) => {
  response.writeHead(status, { 'content-type': 'application/json' });
  response.end(JSON.stringify({ error: { message, type } }));
};

const chunk = (delta: object, finish: string | null = null) =>
  `data: ${JSON.stringify({
    id: 'reply',
    object: 'chat.completion.chunk',
    created: 1,
    model: 'demo',
    choices: [{ index: 0, delta, finish_reason: finish }],
  })}\n\n`;

const say = (text: string): Reply => (response) => {
  response.writeHead(200, { 'content-type': 'text/event-stream' });
  response.end(`${chunk({ role: 'assistant', content: text })}${chunk({}, 'stop')}data: [DONE]\n\n`);
};

const useTool = (text: string): Reply => (response) => {
  const call = { name: 'read', arguments: JSON.stringify({ path: 'notes.txt' }) };
  response.writeHead(200, { 'content-type': 'text/event-stream' });
  response.write(chunk({ role: 'assistant', content: text }));
  response.write(chunk({ tool_calls: [{ index: 0, id: 'call-1', type: 'function', function: call }] }));
  response.end(`${chunk({}, 'tool_calls')}data: [DONE]\n\n`);
};

/** Sends some text, then drops the connection once `release` settles. */
const breakOff = (text: string, release: Promise<unknown>): Reply => (response) => {
  response.writeHead(200, { 'content-type': 'text/event-stream' });
  response.write(chunk({ role: 'assistant', content: text }));
  void release.then(() => response.destroy());
};

describe('a turn the provider refuses', () => {
  const originalHome = process.env.HOME;
  const originalAgentDir = process.env.PIUI_PI_AGENT_DIR;
  let root: string;
  let server: Server;
  let replies: Reply[];
  let requests: number;
  let adapter: PiSdkAdapter | undefined;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), 'piui-turn-failures-'));
    await mkdir(join(root, 'home'));
    await mkdir(join(root, 'agent'));
    await mkdir(join(root, 'project'));
    process.env.HOME = join(root, 'home');
    process.env.PIUI_PI_AGENT_DIR = join(root, 'agent');
    replies = [];
    requests = 0;
    server = createServer((request, response) => {
      request.resume();
      request.on('end', () => {
        requests += 1;
        (replies.length > 1 ? replies.shift() : replies[0])?.(response);
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  });

  afterEach(async () => {
    await adapter?.close();
    adapter = undefined;
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    if (originalHome === undefined) delete process.env.HOME;
    else process.env.HOME = originalHome;
    if (originalAgentDir === undefined) delete process.env.PIUI_PI_AGENT_DIR;
    else process.env.PIUI_PI_AGENT_DIR = originalAgentDir;
    await rm(root, { recursive: true, force: true });
  });

  async function runTurn(
    retry: object = { enabled: false },
    onText: (sessionId: string, generation: number) => Promise<unknown> = async () => undefined,
    texts: readonly string[] = ['Hello'],
  ): Promise<AdapterTurnEvent[]> {
    const agentDir = join(root, 'agent');
    const { port } = server.address() as AddressInfo;
    await writeFile(join(agentDir, 'settings.json'), JSON.stringify({ retry }));
    await writeFile(
      join(agentDir, 'models.json'),
      JSON.stringify({
        providers: {
          'local-demo': {
            baseUrl: `http://127.0.0.1:${port}/v1`,
            api: 'openai-completions',
            apiKey: 'not-a-real-key',
            models: [{ id: 'demo' }],
          },
        },
      }),
    );
    adapter = await PiSdkAdapter.create({
      generation: 1,
      credentials: {
        read: async () => undefined,
        list: async () => [],
        modify: async () => undefined,
        delete: async () => undefined,
      },
      approvalHost: {
        requestApproval: () => Promise.reject(new Error('unexpected-approval')),
        notifyApprovalReady: () => Promise.resolve(),
        abandonApproval: () => Promise.resolve(),
      },
    } as unknown as Parameters<typeof PiSdkAdapter.create>[0]);
    const session = await adapter.createSession({
      workspaceId: 'workspace-1',
      workspaceRevision: 1,
      workspacePath: join(root, 'project'),
      agentDir,
      providerId: 'local-demo',
      modelId: 'demo',
    });
    const events: AdapterTurnEvent[] = [];
    for (const [index, text] of texts.entries()) {
      const turn = adapter.streamTurn(
        {
          requestId: `turn-${index + 1}`,
          sessionId: session.id,
          generation: session.generation,
          text,
          retryPrevious: false,
          images: [],
        },
        new AbortController().signal,
      );
      for await (const event of turn) {
        events.push(event);
        if (event.type === 'text') await onText(session.id, session.generation);
      }
    }
    return events;
  }

  it.each([
    [401, 'Incorrect API key provided: sk-secret', 'provider-key-refused'],
    [403, 'Forbidden', 'provider-key-refused'],
    [402, 'Payment required', 'provider-credit-exhausted'],
    [429, 'You exceeded your current quota, please check your billing details', 'provider-credit-exhausted'],
    [429, 'Rate limit reached for requests', 'provider-rate-limited'],
    [503, 'The server is overloaded', 'provider-unavailable'],
    [404, 'The model does not exist', 'provider-model-unavailable'],
    [400, 'Unsupported parameter', 'provider-turn-failed'],
  ])('ends as failed after HTTP %i "%s"', async (status, message, code) => {
    replies = [refuse(status, message)];
    const events = await runTurn();
    expect(events.at(-1)).toMatchObject({ type: 'failed', code });
    expect(JSON.stringify(events)).not.toContain(message);
  });

  it('ends as failed when the provider cannot be reached', async () => {
    replies = [(response) => void response.destroy()];
    expect((await runTurn()).at(-1)).toMatchObject({
      type: 'failed',
      code: 'provider-unreachable',
    });
  });

  it('keeps the text that arrived before the connection broke, and drops the queue', async () => {
    const { promise: queued, resolve } = Promise.withResolvers<void>();
    replies = [breakOff('Half an ans', queued), say('Nobody should ask for this')];
    const events = await runTurn({ enabled: false }, async (sessionId, generation) => {
      await adapter?.queueFollowUp(sessionId, generation, 'And then this');
      resolve();
    });
    expect(events.filter((event) => event.type === 'text').map((event) => event.text)).toEqual([
      'Half an ans',
    ]);
    expect(events.at(-1)?.type).toBe('failed');
    expect(requests).toBe(1);
  });

  it('does not send a follow-up that was waiting when the turn was stopped', async () => {
    replies = [breakOff('Half an ans', new Promise(() => undefined)), say('Second reply')];
    let stopped = false;
    const events = await runTurn(
      { enabled: false },
      async (sessionId, generation) => {
        if (stopped) return;
        stopped = true;
        await adapter?.queueFollowUp(sessionId, generation, 'And then this');
        await adapter?.stopTurn('turn-1');
      },
      ['Hello', 'Something else'],
    );
    expect(events.filter((event) => event.type === 'stopped')).toHaveLength(1);
    expect(events.at(-1)?.type).toBe('complete');
    expect(requests).toBe(2);
  });

  it('completes when a retry succeeds', async () => {
    replies = [refuse(503, 'overloaded'), say('Hello again')];
    const events = await runTurn({ enabled: true, maxRetries: 2, baseDelayMs: 1 });
    expect(requests).toBeGreaterThan(1);
    expect(events.at(-1)?.type).toBe('complete');
  });

  it.each([
    ['using a tool', useTool('I will look.'), 'I will look.'],
    ['a retry', breakOff('Half an ans', Promise.resolve()), 'Half an ans'],
  ])('starts a new paragraph when Pi writes again after %s', async (_label, first, before) => {
    replies = [first, say('All done.')];
    const events = await runTurn({ enabled: true, maxRetries: 2, baseDelayMs: 1 });
    const text = events.map((event) => (event.type === 'text' ? event.text : '')).join('');
    expect(text).toBe(`${before}\n\nAll done.`);
    expect(events.at(-1)?.type).toBe('complete');
  });

  it('completes an ordinary reply', async () => {
    replies = [say('Hello')];
    expect((await runTurn()).at(-1)?.type).toBe('complete');
  });
});

describe('turnFailureCode', () => {
  it.each([
    ['401 {"type":"error","error":{"type":"authentication_error"}}', 'provider-key-refused'],
    ['No API key found for openai.\n\nUse /login', 'provider-key-missing'],
    ['400 {"error":{"message":"Your credit balance is too low"}}', 'provider-credit-exhausted'],
    ['You have hit your ChatGPT usage limit (plus plan).', 'provider-credit-exhausted'],
    ['529 {"type":"error","error":{"type":"overloaded_error"}}', 'provider-unavailable'],
    ['Connection error.: connect ECONNREFUSED 127.0.0.1:1', 'provider-unreachable'],
    ['fetch failed: getaddrinfo ENOTFOUND api.example.com', 'provider-unreachable'],
    ['prompt is too long: 213462 tokens > 200000 maximum', 'conversation-too-long'],
    ['Request 4290 was odd', 'provider-turn-failed'],
    [undefined, 'provider-turn-failed'],
  ])('reads %j', (message, code) => {
    expect(turnFailureCode(message)).toBe(code);
  });
});
