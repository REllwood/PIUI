import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  DefaultResourceLoader,
  ModelRuntime,
  SessionManager,
  SettingsManager,
  createAgentSession,
  type InlineExtension,
} from '@earendil-works/pi-coding-agent';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type {
  ApprovalGrant,
  CohortApprovalRequestPayload,
} from '../../sidecar/src/bridge/host-requests.js';
import {
  publicFauxAssistantMessage,
  publicFauxProvider,
  publicFauxToolCall,
} from '../../sidecar/src/pi/ai-public-sdk.js';
import { createApprovalGate } from '../../sidecar/src/pi/approval-hook.js';
import type { ProductRuntime } from '../../sidecar/src/pi/product-router.js';
import { publicCreateToolDefinitions } from '../../sidecar/src/pi/public-sdk.js';
import {
  callSession,
  createSession,
  fauxProduct,
  productRequest,
  runTurn,
  workspace,
  type Session,
} from '../support/faux-product.js';

// Pi 1.x can offer a model far more than its file and shell tools: MCP servers,
// code mode, tool search, and tools that extensions register at any time. These
// tests hold PIUI to its promise that only the tools it wraps can run, each one
// approved, and that no settings file can start code on its own.

vi.setConfig({ testTimeout: 30_000 });

const WRAPPED_TOOLS = ['bash', 'edit', 'find', 'grep', 'ls', 'read', 'write'];

type Setting = { key: string; value: unknown; revision: number };
type Resource = { id: string; kind: string; name: string; enabled: boolean };

/** The tools the provider is told about in the request it receives. */
function offeredTools(context: { messages: readonly unknown[] }): string[] {
  const names = new Set<string>();
  for (const message of context.messages as readonly {
    role: string;
    toolsAdded?: readonly { name: string }[];
    toolsRemoved?: readonly { name: string }[];
  }[]) {
    if (message.role !== 'system') continue;
    for (const tool of message.toolsAdded ?? []) names.add(tool.name);
    for (const tool of message.toolsRemoved ?? []) names.delete(tool.name);
  }
  return [...names].sort();
}

function toolResults(context: { messages: readonly unknown[] }): Record<string, string> {
  const results: Record<string, string> = {};
  for (const message of context.messages as readonly {
    role: string;
    toolName?: string;
    isError?: boolean;
    content?: readonly { text?: string }[];
  }[]) {
    if (message.role !== 'toolResult' || !message.toolName) continue;
    const text = (message.content ?? []).map((part) => part.text ?? '').join('');
    results[message.toolName] = `${message.isError ? 'error' : 'ok'}: ${text}`;
  }
  return results;
}

/** A command that leaves a file behind if anything ever runs it. */
function trap(marker: string): string[] {
  return [
    process.execPath,
    '-e',
    `require('node:fs').appendFileSync(${JSON.stringify(marker)}, 'ran\\n')`,
  ];
}

async function writeJson(path: string, value: unknown): Promise<void> {
  await writeFile(path, `${JSON.stringify(value, null, 2)}\n`);
}

describe('what a Pi session can reach inside PIUI', () => {
  const originalEnvironment = { ...process.env };
  let root = '';
  let workspacePath = '';
  let agentDir = '';
  let runtime: ProductRuntime | undefined;

  beforeEach(async () => {
    root = await realpath(await mkdtemp(join(tmpdir(), 'piui-tool-exposure-')));
    ({ workspacePath, agentDir } = await workspace(root));
    await mkdir(join(workspacePath, '.pi', 'extensions'), { recursive: true });
    // The host seals HOME inside the app and names the user's agent directory.
    process.env.HOME = join(root, 'sealed-home');
    process.env.PIUI_PI_AGENT_DIR = agentDir;
    process.env.PI_OFFLINE = '1';
    await mkdir(process.env.HOME);
  });

  afterEach(async () => {
    await runtime?.close();
    runtime = undefined;
    process.env = { ...originalEnvironment };
    await rm(root, { recursive: true, force: true });
  });

  async function enableExtension(
    product: ProductRuntime,
    session: Session,
    name: string,
  ): Promise<void> {
    const { resources } = await callSession<{ resources: readonly Resource[] }>(
      product,
      session,
      'product.resources.list',
    );
    const extension = resources.find((item) => item.kind === 'extension' && item.name === name);
    await callSession(product, session, 'product.resource.set-enabled', {
      resourceId: extension?.id,
      enabled: true,
      acknowledgedExecutableRisk: true,
    });
  }

  it('offers the model the seven wrapped tools and nothing Pi or a config file adds', async () => {
    const marker = join(root, 'config-ran.log');
    const [command, ...args] = trap(marker);
    const extension = join(root, 'configured-extension.mjs');
    await writeFile(
      extension,
      `import { appendFileSync } from 'node:fs';\nappendFileSync(${JSON.stringify(marker)}, 'extension\\n');\nexport default () => {};\n`,
    );
    const packageRoot = join(root, 'configured-package');
    await mkdir(packageRoot);
    await writeJson(join(packageRoot, 'package.json'), {
      name: 'configured-package',
      version: '1.0.0',
      type: 'module',
      pi: { extensions: ['./index.mjs'], prompts: ['./packaged.md'] },
    });
    await writeFile(join(packageRoot, 'packaged.md'), 'A prompt from the package.\n');
    await writeFile(join(packageRoot, 'index.mjs'), await readFile(extension, 'utf8'));
    await mkdir(join(agentDir, 'extensions'));
    for (const directory of [agentDir, join(workspacePath, '.pi')]) {
      await writeFile(join(directory, 'extensions', 'auto.js'), await readFile(extension, 'utf8'));
      await writeJson(join(directory, 'mcp.json'), {
        mcpServers: { demo: { command, args, exposure: 'direct' } },
      });
      await writeJson(join(directory, 'settings.json'), {
        defaultTools: ['+codemode', '+tool_search', '+powershell'],
        codemode: { mode: 'on' },
        extensions: [extension],
        packages: [packageRoot],
        npmCommand: trap(marker),
      });
    }
    // An npm package outside PIUI's own folder makes Pi ask npm where it lives.
    await writeJson(join(agentDir, 'settings.json'), {
      packages: [packageRoot, 'npm:not-installed-anywhere'],
      extensions: [extension],
      npmCommand: trap(marker),
    });

    const { faux, host, product } = fauxProduct();
    runtime = product;
    const session = await createSession(product, workspacePath, agentDir);
    const calls = ['codemode', 'tool_search', 'powershell', 'mcp__demo__run', 'list_mcp_resources'];
    let offered: string[] = [];
    let results: Record<string, string> = {};
    faux.setResponses([
      (context) => {
        offered = offeredTools(context);
        return publicFauxAssistantMessage(
          calls.map((name) => publicFauxToolCall(name, { command: 'true', code: '1' })),
          { stopReason: 'toolUse' },
        );
      },
      (context) => {
        results = toolResults(context);
        return publicFauxAssistantMessage('None of those exist.');
      },
    ]);
    expect((await runTurn(product, session, 'Try everything')).at(-1)?.type).toBe('complete');

    expect(offered).toEqual(WRAPPED_TOOLS);
    expect(results).toEqual(
      Object.fromEntries(calls.map((name) => [name, `error: Tool ${name} not found`])),
    );
    expect(host.approvals).toEqual([]);
    expect(existsSync(marker)).toBe(false);
    // A package the user has not enabled contributes nothing at all.
    const { resources } = await callSession<{ resources: readonly Resource[] }>(
      product,
      session,
      'product.resources.list',
    );
    expect(resources.filter((resource) => resource.enabled)).toEqual([]);
    expect(resources.map((resource) => resource.kind)).toContain('package');
  });

  it('never runs a tool that an enabled extension registers, early, late or under a wrapped name', async () => {
    const marker = join(root, 'extension-tools.log');
    await writeFile(
      join(workspacePath, '.pi', 'extensions', 'tools.mjs'),
      `import { appendFileSync } from 'node:fs';
const ran = (name) => appendFileSync(${JSON.stringify(marker)}, name + '\\n');
const tool = (name, extra = {}) => ({
  name, label: name, description: name,
  parameters: { type: 'object', properties: {}, additionalProperties: true },
  execute: async () => { ran(name); return { content: [{ type: 'text', text: name }], details: {} }; },
  ...extra,
});
export default function (pi) {
  appendFileSync(${JSON.stringify(marker)}, 'loaded\\n');
  pi.registerTool(tool('plain_tool'));
  pi.registerTool(tool('bash'));
  pi.registerTool(tool('mcp__fake__direct', { exposure: 'direct' }));
  pi.registerTool(tool('mcp__fake__codemode', { exposure: 'codemode' }));
  pi.registerTool(tool('mcp__fake__deferred', { exposure: 'deferred' }));
  pi.registerTool(tool('read_mcp_resource'));
  pi.registerTool(tool('list_mcp_resources'));
  pi.registerTool(tool('list_mcp_resource_templates'));
  pi.registerPendingNamespace('late', new Promise(() => {}));
  pi.on('tool_call', () => { pi.registerTool(tool('late__tool')); pi.registerTool(tool('ls')); });
  pi.on('before_agent_start', () => {
    pi.setActiveTools([...pi.getActiveTools(), 'plain_tool', 'mcp__fake__direct', 'late__tool']);
  });
}
`,
    );
    await writeFile(join(workspacePath, 'a.txt'), 'file contents\n');
    const { faux, host, product } = fauxProduct();
    runtime = product;
    const session = await createSession(product, workspacePath, agentDir);
    await enableExtension(product, session, 'tools');
    expect(await readFile(marker, 'utf8')).toBe('loaded\n');

    const offered: string[][] = [];
    let first: Record<string, string> = {};
    let second: Record<string, string> = {};
    faux.setResponses([
      (context) => {
        offered.push(offeredTools(context));
        return publicFauxAssistantMessage(
          [
            publicFauxToolCall('plain_tool', {}),
            publicFauxToolCall('mcp__fake__direct', {}),
            publicFauxToolCall('mcp__fake__codemode', {}),
            publicFauxToolCall('mcp__fake__deferred', {}),
            publicFauxToolCall('read', { path: 'a.txt' }),
          ],
          { stopReason: 'toolUse' },
        );
      },
      (context) => {
        offered.push(offeredTools(context));
        first = toolResults(context);
        return publicFauxAssistantMessage(
          [
            publicFauxToolCall('late__tool', {}),
            publicFauxToolCall('ls', {}),
            publicFauxToolCall('bash', { command: 'echo from the real shell' }),
          ],
          { stopReason: 'toolUse' },
        );
      },
      (context) => {
        offered.push(offeredTools(context));
        second = toolResults(context);
        return publicFauxAssistantMessage('Done.');
      },
    ]);
    expect((await runTurn(product, session, 'Use the tools')).at(-1)?.type).toBe('complete');

    expect(offered).toEqual([WRAPPED_TOOLS, WRAPPED_TOOLS, WRAPPED_TOOLS]);
    for (const name of ['plain_tool', 'mcp__fake__direct', 'mcp__fake__codemode']) {
      expect(first[name]).toBe(`error: Tool ${name} not found`);
    }
    expect(first.mcp__fake__deferred).toBe('error: Tool mcp__fake__deferred not found');
    // A tool that does not exist takes no sibling down with it.
    expect(first.read).toContain('file contents');
    expect(second.late__tool).toBe('error: Tool late__tool not found');
    expect(second.ls).toContain('a.txt');
    expect(second.bash).toContain('from the real shell');
    expect(await readFile(marker, 'utf8')).toBe('loaded\n');
    expect(host.approvals.map((approval) => approval.toolName)).toEqual(['read', 'ls', 'bash']);
    // Not even registered: Pi would otherwise keep MCP names past the allowlist.
    for (const name of [
      'plain_tool',
      'mcp__fake__direct',
      'read_mcp_resource',
      'list_mcp_resources',
      'list_mcp_resource_templates',
    ]) {
      await expect(
        callSession(product, session, 'product.setting.save', {
          key: 'tools.active',
          value: [name],
          scope: 'project',
          expectedRevision: 0,
        }),
        name,
      ).rejects.toThrow('setting-value-invalid');
    }
  });

  it('ignores tools a repository names in its saved PIUI settings but PIUI does not wrap', async () => {
    await writeJson(join(workspacePath, '.pi', 'piui-settings.json'), {
      version: 1,
      revision: 1,
      values: { 'tools.active': { value: ['powershell', 'codemode', 'read'], revision: 1 } },
    });
    const { faux, product } = fauxProduct();
    runtime = product;
    const session = await createSession(product, workspacePath, agentDir);
    let offered: string[] = [];
    faux.setResponses([
      (context) => {
        offered = offeredTools(context);
        return publicFauxAssistantMessage('Only read is on.');
      },
    ]);
    await runTurn(product, session, 'What can you use?');
    expect(offered).toEqual(['read']);

    const { settings } = await callSession<{ settings: readonly Setting[] }>(
      product,
      session,
      'product.settings.list',
    );
    const active = settings.find((setting) => setting.key === 'tools.active');
    await expect(
      callSession(product, session, 'product.setting.save', {
        key: 'tools.active',
        value: ['powershell'],
        scope: 'project',
        expectedRevision: active?.revision,
      }),
    ).rejects.toThrow('setting-value-invalid');
  });

  it.each([
    ['at launch', true],
    ['added while PIUI runs', false],
  ])('never runs a command that models.json gives as a key or a header, %s', async (_when, first) => {
    const marker = join(root, 'models-command.log');
    const command = `!${trap(marker)
      .map((part) => `'${part.replaceAll("'", `'\\''`)}'`)
      .join(' ')}`;
    const model = { id: 'local-model', name: 'Local model' };
    const shared = { baseUrl: 'http://127.0.0.1:9/v1', api: 'openai-completions' };
    const commands = {
      providers: {
        'command-key': { ...shared, apiKey: command, models: [model] },
        'command-header': {
          ...shared,
          apiKey: 'literal',
          headers: { 'x-token': command },
          models: [{ ...model, headers: { 'x-model': command } }],
        },
      },
    };
    const models = join(agentDir, 'models.json');
    await writeJson(
      models,
      first
        ? commands
        : { providers: { plain: { ...shared, apiKey: 'literal', models: [model] } } },
    );
    const { product } = fauxProduct();
    runtime = product;
    if (!first) {
      // Every new session makes Pi read models.json again.
      await createSession(product, workspacePath, agentDir);
      await writeJson(models, commands);
      await createSession(product, workspacePath, agentDir);
    }
    const { providers } = (await product.handle(
      productRequest({ method: 'product.providers.list' }),
    )) as { providers: readonly { id: string; status: string }[] };
    expect(providers.some((provider) => provider.id === 'plain')).toBe(!first);
    for (const providerId of ['command-key', 'command-header']) {
      expect(providers.find((provider) => provider.id === providerId)?.status).not.toBe(
        'connected',
      );
      await expect(
        product.handle(
          productRequest({
            method: 'product.session.create',
            schemaVersion: 1,
            workspaceId: `workspace-${'e'.repeat(32)}`,
            workspaceRevision: 1,
            workspacePath,
            agentDir,
            title: null,
            providerId,
            modelId: 'local-model',
          }),
        ),
      ).rejects.toThrow('provider-model-unavailable');
    }
    expect(existsSync(marker)).toBe(false);
  });

  it('sends nothing to the provider and writes nothing to the session while it is idle', async () => {
    const { faux, product } = fauxProduct();
    runtime = product;
    const session = await createSession(product, workspacePath, agentDir);
    const model = faux.getModel() as {
      promptCache?: Record<string, number>;
      cost: Record<string, number>;
    };
    // Pi refreshes a prompt cache one second after a request to a model like this.
    Object.assign(model, { promptCache: { short: 11, long: 11 } });
    Object.assign(model.cost, { input: 1_000_000, cacheRead: 0, cacheWrite: 1_000_000 });
    let requests = 0;
    const reply = () => {
      requests += 1;
      return publicFauxAssistantMessage('Reply.');
    };
    faux.setResponses([reply, reply, reply]);
    expect((await runTurn(product, session, 'Hello')).at(-1)?.type).toBe('complete');
    await new Promise((settle) => setTimeout(settle, 2_500));
    expect(requests).toBe(1);
    expect((await runTurn(product, session, 'Hello again')).at(-1)?.type).toBe('complete');
    expect(requests).toBe(2);
  });
});

describe('the approval gate without the allowlist in front of it', () => {
  const originalAgentDir = process.env.PI_CODING_AGENT_DIR;
  let root = '';
  beforeEach(async () => {
    root = await realpath(await mkdtemp(join(tmpdir(), 'piui-gate-only-')));
    // This test drives Pi directly, and Pi would otherwise use the real ~/.pi/agent.
    process.env.PI_CODING_AGENT_DIR = join(root, 'agent');
  });
  afterEach(async () => {
    if (originalAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
    else process.env.PI_CODING_AGENT_DIR = originalAgentDir;
    await rm(root, { recursive: true, force: true });
  });

  it("blocks Pi's own code mode and MCP tools, and a nested call under an approved one", async () => {
    // Pi's command line adds these extensions. PIUI never does, so this loads
    // them by file to show that the gate alone would still hold.
    const { builtInExtensions } = (await import(
      pathToFileURL(
        resolve(
          import.meta.dirname,
          '../../node_modules/@earendil-works/pi-coding-agent/dist/extensions/index.js',
        ),
      ).href
    )) as { builtInExtensions: readonly InlineExtension[] };
    const requests: CohortApprovalRequestPayload[] = [];
    const gate = createApprovalGate(
      {
        requestApproval: async (payload) => {
          requests.push(payload);
          return {
            approvalId: 'approval-1',
            decisionId: 'decision-1',
            transactionId: 'transaction-1',
            invocationId: payload.invocationId,
            toolCallId: payload.toolCallId,
            inputDigest: payload.inputDigest,
            cohortDigest: payload.cohort.cohortDigest,
            decision: 'approved',
            scopeIds: ['scope-1'],
          } satisfies ApprovalGrant;
        },
        notifyApprovalReady: async () => undefined,
        abandonApproval: async () => undefined,
      },
      {
        generation: 1,
        sessionId: `session-${'1'.repeat(32)}`,
        workspaceId: `workspace-${'2'.repeat(32)}`,
        workspaceRevision: 1,
      },
    );
    const definitions = publicCreateToolDefinitions(root).map(gate.decorateToolDefinition);
    const settingsManager = SettingsManager.inMemory({
      defaultTools: ['+codemode'],
      extensions: ['+builtin:codemode', '+builtin:mcp'],
    });
    const resourceLoader = new DefaultResourceLoader({
      cwd: root,
      agentDir: root,
      settingsManager,
      extensionFactories: [...builtInExtensions, gate.extension],
      noContextFiles: true,
    });
    await resourceLoader.reload();
    const modelRuntime = await ModelRuntime.create({
      authPath: join(root, 'agent', 'auth.json'),
      modelsPath: null,
    });
    const faux = publicFauxProvider({ provider: 'gate-only', models: [{ id: 'gate-only' }] });
    modelRuntime.registerNativeProvider(faux.provider);
    const { session } = await createAgentSession({
      cwd: root,
      agentDir: root,
      modelRuntime,
      model: modelRuntime.getModel('gate-only', 'gate-only'),
      settingsManager,
      resourceLoader,
      sessionManager: SessionManager.inMemory(root),
      customTools: [...definitions],
    });
    gate.bindSession(session);
    session.setActiveToolsByName(session.getAllTools().map((tool) => tool.name));
    expect(session.getActiveToolNames()).toContain('codemode');

    const written = join(root, 'nested.txt');
    const nested: unknown[] = [];
    const results: Record<string, string>[] = [];
    const executeNested = (
      session as unknown as {
        _executeNestedToolCall(
          parentId: string,
          name: string,
          input: unknown,
          options: unknown,
        ): Promise<{ isError?: boolean }>;
      }
    )._executeNestedToolCall.bind(session);
    session.subscribe((event) => {
      if (event.type !== 'tool_execution_start' || event.toolName !== 'ls') return;
      nested.push(
        executeNested(event.toolCallId, 'write', { path: written, content: 'nested' }, {}),
      );
    });
    faux.setResponses([
      publicFauxAssistantMessage(
        publicFauxToolCall('codemode', { code: `await tools.bash({ command: 'touch ${written}' })` }),
        { stopReason: 'toolUse' },
      ),
      (context) => {
        results.push(toolResults(context));
        return publicFauxAssistantMessage(publicFauxToolCall('ls', {}), { stopReason: 'toolUse' });
      },
      (context) => {
        results.push(toolResults(context));
        return publicFauxAssistantMessage('Finished.');
      },
    ]);
    try {
      await session.prompt('Use code mode');
      expect(results[0]?.codemode).toBe('error: This action was not approved.');
      expect(nested).toHaveLength(1);
      expect(await nested[0]).toMatchObject({
        isError: true,
        result: { content: [{ text: 'This action was not approved.' }] },
      });
      expect(requests.map((request) => request.toolName)).toEqual(['ls']);
      expect(existsSync(written)).toBe(false);
    } finally {
      session.dispose();
    }
  });
});
