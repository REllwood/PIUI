import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  realpath,
  rm,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  publicFauxAssistantMessage,
  publicFauxToolCall,
} from '../../sidecar/src/pi/ai-public-sdk.js';
import type { ProductRuntime } from '../../sidecar/src/pi/product-router.js';
import { publicDefaultSessionDir } from '../../sidecar/src/pi/public-sdk.js';
import {
  MODEL,
  PROVIDER,
  callSession,
  createSession,
  deferred,
  fauxProduct,
  productRequest,
  runTurn,
  streamedText,
  turnRequest,
  collect,
  workspace,
  workspaceId,
  type Session,
} from '../support/faux-product.js';

vi.setConfig({ testTimeout: 30_000 });

type Message = { role: string; text: string; kind: string };
type Listed = { sessions: readonly (Session & { title: string; preview: string })[] };

describe("sessions in the user's own Pi folder", () => {
  const originalEnvironment = { ...process.env };
  let root = '';
  let sealedHome = '';
  let workspacePath = '';
  let agentDir = '';
  let sessionDir = '';
  let runtime: ProductRuntime | undefined;

  beforeEach(async () => {
    root = await realpath(await mkdtemp(join(tmpdir(), 'piui-session-storage-')));
    ({ workspacePath, agentDir } = await workspace(root));
    sessionDir = publicDefaultSessionDir(workspacePath, agentDir);
    // Pi would keep its own default folder under this HOME, which the host seals
    // inside the signed app. Nothing may ever land there.
    sealedHome = join(root, 'sealed-home');
    await mkdir(sealedHome);
    process.env.HOME = sealedHome;
    process.env.PIUI_PI_AGENT_DIR = agentDir;
    process.env.PI_OFFLINE = '1';
  });

  afterEach(async () => {
    await runtime?.close();
    runtime = undefined;
    process.env = { ...originalEnvironment };
    await rm(root, { recursive: true, force: true });
  });

  /** Writes a session the way another Pi would leave it, one parent after the other. */
  async function writeSession(entries: readonly Record<string, unknown>[]): Promise<string> {
    await mkdir(sessionDir, { recursive: true });
    const id = randomUUID();
    const timestamp = '2026-07-25T01:02:03.000Z';
    let parentId: string | null = null;
    const lines: unknown[] = [{ type: 'session', version: 3, id, timestamp, cwd: workspacePath }];
    entries.forEach((entry, index) => {
      const entryId = `entry-${index}`;
      lines.push({ id: entryId, parentId, timestamp, ...entry });
      parentId = entryId;
    });
    const path = join(sessionDir, `2026-07-25T01-02-03-000Z_${id}.jsonl`);
    await writeFile(path, lines.map((line) => `${JSON.stringify(line)}\n`).join(''));
    return path;
  }

  const user = (text: string) => ({
    type: 'message',
    message: { role: 'user', content: [{ type: 'text', text }], timestamp: 1_784_941_323_000 },
  });
  const assistant = (text: string) => ({
    type: 'message',
    message: {
      role: 'assistant',
      content: [{ type: 'text', text }],
      api: 'piui-e2e-api',
      provider: PROVIDER,
      model: MODEL,
      usage: {
        input: 1,
        output: 1,
        cacheRead: 0,
        cacheWrite: 0,
        totalTokens: 2,
        cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
      },
      stopReason: 'stop',
      timestamp: 1_784_941_324_000,
    },
  });

  async function listSessions(product: ProductRuntime): Promise<Listed['sessions']> {
    const listed = (await product.handle(
      productRequest({
        method: 'product.sessions.list',
        schemaVersion: 1,
        workspaceId,
        workspaceRevision: 1,
        workspacePath,
        agentDir,
      }),
    )) as Listed;
    return listed.sessions;
  }

  async function resume(product: ProductRuntime, session: Session): Promise<Session> {
    const { session: resumed } = await callSession<{ session: Session }>(
      product,
      session,
      'product.session.resume',
    );
    return resumed;
  }

  it('forks a resumed session beside its source and leaves the sealed home empty', async () => {
    await writeSession([user('Earlier question'), assistant('Earlier answer')]);
    const { faux, product } = fauxProduct();
    runtime = product;
    const [listed] = await listSessions(product);
    const resumed = await resume(product, listed!);
    const { session: forked } = await callSession<{ session: Session }>(
      product,
      resumed,
      'product.session.fork',
    );
    faux.setResponses([publicFauxAssistantMessage('On the fork.')]);
    expect((await runTurn(product, forked, 'Continue')).at(-1)?.type).toBe('complete');

    const files = (await readdir(sessionDir)).filter((name) => name.endsWith('.jsonl'));
    expect(files).toHaveLength(2);
    expect(await listSessions(product)).toHaveLength(2);
    expect(await readdir(sealedHome)).toEqual([]);
  });

  it('reads past entry types it does not know and still gates a tool call after them', async () => {
    await writeFile(join(workspacePath, 'a.txt'), 'file contents\n');
    await writeSession([
      {
        type: 'message',
        message: {
          role: 'system',
          content: '',
          sections: { preamble: 'You are Pi.' },
          toolsAdded: [
            { name: 'read', description: 'Read', parameters: { type: 'object', properties: {} } },
            { name: 'codemode', description: 'Code', parameters: { type: 'object', properties: {} } },
          ],
          timestamp: 1_784_941_322_000,
        },
      },
      user('First question'),
      assistant('First answer'),
      { type: 'context_edit', targetId: 'entry-2', replacement: null },
      {
        type: 'usage',
        kind: 'cache_warm',
        provider: PROVIDER,
        model: MODEL,
        usage: assistant('').message.usage,
      },
      {
        type: 'message',
        message: { role: 'system', content: 'A full prompt as text.', timestamp: 1_784_941_325_000 },
      },
      { type: 'something_from_a_later_pi', payload: { nested: true } },
    ]);
    const { faux, host, product } = fauxProduct();
    runtime = product;
    const [listed] = await listSessions(product);
    const resumed = await resume(product, listed!);
    const inspect = async () =>
      (
        await callSession<{ messages: readonly Message[] }>(
          product,
          resumed,
          'product.session.inspect',
        )
      ).messages.map((message) => `${message.role}:${message.text}`);
    // Pi keeps its own prompt in the session as system messages. They are not conversation.
    expect(await inspect()).toEqual(['user:First question', 'assistant:First answer']);

    let sent: string[] = [];
    faux.setResponses([
      (context) => {
        sent = context.messages.map((message) => message.role);
        return publicFauxAssistantMessage(publicFauxToolCall('read', { path: 'a.txt' }), {
          stopReason: 'toolUse',
        });
      },
      publicFauxAssistantMessage('Read it.'),
    ]);
    expect((await runTurn(product, resumed, 'Read the file')).at(-1)?.type).toBe('complete');
    expect(host.approvals.map((approval) => approval.toolName)).toEqual(['read']);
    // The edit hides the first answer from the model and from nobody else.
    expect(sent.filter((role) => role !== 'system')).toEqual(['user', 'user']);
    expect(await inspect()).toEqual([
      'user:First question',
      'assistant:First answer',
      'user:Read the file',
      'assistant:Read it.',
    ]);
  });

  it('keeps a first question whose turn failed, and answers it after a resume', async () => {
    const { faux, product } = fauxProduct();
    runtime = product;
    const session = await createSession(product, workspacePath, agentDir);
    faux.setResponses([
      publicFauxAssistantMessage('', { stopReason: 'error', errorMessage: 'the provider is down' }),
    ]);
    await runTurn(product, session, 'Is anyone there?');
    const resumed = await resume(product, session);
    faux.setResponses([publicFauxAssistantMessage('Yes, now.')]);
    const events = await runTurn(product, resumed, 'And now?');
    expect(streamedText(events)).toBe('Yes, now.');
    expect(events.at(-1)?.type).toBe('complete');
  });

  it('counts the session as busy while Pi is still preparing a turn', async () => {
    const { faux, product } = fauxProduct();
    runtime = product;
    const gatePath = join(root, 'let-the-turn-start');
    await mkdir(join(workspacePath, '.pi', 'extensions'), { recursive: true });
    await writeFile(
      join(workspacePath, '.pi', 'extensions', 'slow.mjs'),
      `import { existsSync } from 'node:fs';
export default (pi) => pi.on('before_agent_start', async () => {
  while (!existsSync(${JSON.stringify(gatePath)})) await new Promise((r) => setTimeout(r, 10));
});
`,
    );
    const session = await createSession(product, workspacePath, agentDir);
    const { resources } = await callSession<{ resources: readonly { id: string; kind: string }[] }>(
      product,
      session,
      'product.resources.list',
    );
    await callSession(product, session, 'product.resource.set-enabled', {
      resourceId: resources.find((resource) => resource.kind === 'extension')?.id,
      enabled: true,
      acknowledgedExecutableRisk: true,
    });
    const seen: string[] = [];
    const answer = (text: string) => (context: { messages: readonly { role: string }[] }) => {
      seen.push(context.messages.filter((message) => message.role === 'user').length.toString());
      return publicFauxAssistantMessage(text);
    };
    faux.setResponses([answer('First.'), answer('Second.')]);
    const started = deferred();
    const events: string[] = [];
    const turn = (async () => {
      const stream = product.stream(
        turnRequest(session.id, 1, 'Begin'),
        new AbortController().signal,
      );
      for await (const event of stream) {
        if (event.type === 'started') started.resolve();
        events.push(event.type === 'text' ? (event.text ?? '') : event.type);
      }
    })();
    await started.promise;
    await expect(
      callSession(product, session, 'product.session.rename', { title: 'Too early' }),
    ).rejects.toThrow('session-busy');
    await expect(
      collect(product.stream(turnRequest(session.id, 1, 'Again'), new AbortController().signal)),
    ).rejects.toThrow('session-busy');
    // Pi queues into the starting turn instead of starting a second one.
    await vi.waitFor(() =>
      callSession(product, session, 'product.queue.followup', { text: 'Then this' }),
    );
    await writeFile(gatePath, '');
    await turn;
    expect(events.at(-1)).toBe('complete');
    expect(events.join('')).toContain('First.\n\nSecond.');
    expect(seen).toEqual(['1', '2']);
  });

  it('opens a session when the saved model or its provider is gone', async () => {
    await writeFile(
      join(agentDir, 'piui-settings.json'),
      JSON.stringify({
        version: 1,
        revision: 2,
        values: {
          'model.provider': { value: 'openai-codex', revision: 1 },
          'model.id': { value: 'gpt-5.4', revision: 2 },
        },
      }),
    );
    const { faux, product } = fauxProduct();
    runtime = product;
    const session = await createSession(product, workspacePath, agentDir);
    const { settings } = await callSession<{
      settings: readonly { key: string; value: unknown; revision: number }[];
    }>(product, session, 'product.settings.list');
    const value = (key: string) => settings.find((setting) => setting.key === key);
    expect(value('model.provider')?.value).toBe(PROVIDER);
    expect(value('model.id')?.value).toBe(MODEL);
    faux.setResponses([publicFauxAssistantMessage('Working.')]);
    expect(streamedText(await runTurn(product, session, 'Hello'))).toBe('Working.');
    // Saving over the stale value is not a conflict.
    await expect(
      callSession(product, session, 'product.setting.save', {
        key: 'model.id',
        value: MODEL,
        scope: 'global',
        expectedRevision: value('model.id')?.revision,
      }),
    ).resolves.toMatchObject({ setting: { value: MODEL } });
  });

  it('keeps an Azure credential and model choice saved before Pi renamed the provider', async () => {
    const { host, product } = fauxProduct();
    runtime = product;
    host.credentials.set('azure-openai-responses', {
      type: 'api_key',
      key: 'fixture-key',
      env: { AZURE_OPENAI_BASE_URL: 'https://fixture.invalid/openai/v1' },
    });
    const providers = async () =>
      (
        (await product.handle(productRequest({ method: 'product.providers.list' }))) as {
          providers: readonly { id: string; status: string; models: readonly { id: string }[] }[];
        }
      ).providers;
    const azure = (await providers()).find((provider) => provider.id === 'azure');
    expect(azure?.status).toBe('connected');
    const modelId = azure!.models[0]!.id;
    await writeFile(
      join(agentDir, 'piui-settings.json'),
      JSON.stringify({
        version: 1,
        revision: 1,
        values: {
          'model.provider': { value: 'azure-openai-responses', revision: 1 },
          'model.id': { value: modelId, revision: 1 },
        },
      }),
    );
    const created = (await product.handle(
      productRequest({
        method: 'product.session.create',
        schemaVersion: 1,
        workspaceId,
        workspaceRevision: 1,
        workspacePath,
        agentDir,
        title: null,
        providerId: 'azure-openai-responses',
        modelId,
      }),
    )) as { session: Session };
    const { settings } = await callSession<{ settings: readonly { key: string; value: unknown }[] }>(
      product,
      created.session,
      'product.settings.list',
    );
    expect(settings.find((setting) => setting.key === 'model.provider')?.value).toBe('azure');
    expect(settings.find((setting) => setting.key === 'model.id')?.value).toBe(modelId);
    // Reading does not move the secret, and logging out leaves neither copy.
    expect([...host.credentials.keys()]).toEqual(['azure-openai-responses']);
    host.credentials.set('azure', { type: 'api_key', key: 'newer-key' });
    await product.handle(
      productRequest({ method: 'product.provider.logout', schemaVersion: 1, providerId: 'azure' }),
    );
    expect(host.credentials.size).toBe(0);
    expect((await providers()).find((provider) => provider.id === 'azure')?.status).toBe(
      'not-connected',
    );
  });

  it("changes none of the user's Pi files when it lists, resumes and configures a session", async () => {
    await writeSession([user('Earlier question'), assistant('Earlier answer')]);
    const files = {
      'auth.json': '{ "openai": { "type": "api_key", "key": "fixture" } }',
      // Settings Pi 1.x renames or removes when it saves them.
      'settings.json':
        '{"enableInstallTelemetry":false,"showCacheMissNotices":true,"queueMode":"all","retry":{"maxDelayMs":5}}',
      'models.json': '{ "providers": {} } // a comment Pi allows\n',
    };
    for (const [name, text] of Object.entries(files)) await writeFile(join(agentDir, name), text);
    const [sessionFile] = await readdir(sessionDir);
    const before = await readFile(join(sessionDir, sessionFile!), 'utf8');

    const { product } = fauxProduct();
    runtime = product;
    const [listed] = await listSessions(product);
    const resumed = await resume(product, listed!);
    await callSession(product, resumed, 'product.setting.save', {
      key: 'compaction.enabled',
      value: false,
      scope: 'global',
      expectedRevision: 0,
    });
    await product.close();
    runtime = undefined;

    for (const [name, text] of Object.entries(files)) {
      expect(await readFile(join(agentDir, name), 'utf8'), name).toBe(text);
    }
    expect((await readFile(join(sessionDir, sessionFile!), 'utf8')).startsWith(before)).toBe(true);
    expect(existsSync(join(agentDir, 'piui-settings.json'))).toBe(true);
    expect(await readdir(sealedHome)).toEqual([]);
  });
});
