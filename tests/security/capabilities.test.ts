import { readFileSync, readdirSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import viteConfig from '../../vite.config';

const root = resolve(import.meta.dirname, '../..');

function sourceFiles(directory: string): string[] {
  const result: string[] = [];
  for (const name of readdirSync(directory)) {
    const path = resolve(directory, name);
    const state = statSync(path);
    if (state.isDirectory()) result.push(...sourceFiles(path));
    else if (/\.(?:ts|tsx)$/u.test(name)) result.push(path);
  }
  return result;
}

function invokedCommands(): Set<string> {
  const commands = new Set<string>();
  for (const path of sourceFiles(resolve(root, 'src'))) {
    const source = readFileSync(path, 'utf8');
    for (const match of source.matchAll(
      /\binvoke(?:<[\s\S]{0,800}?>)?\s*\(\s*(['"])([a-z0-9_]+)\1/gu,
    )) {
      if (match[2]) commands.add(match[2]);
    }
  }
  return commands;
}

function registeredCommands(): Set<string> {
  const source = readFileSync(resolve(root, 'src-tauri/src/lib.rs'), 'utf8');
  const handlers = [...source.matchAll(/tauri::generate_handler!\[([\s\S]*?)\n\s*\]/gu)];
  if (handlers.length === 0) throw new Error('Tauri command handler inventory was not found');
  return new Set(
    handlers
      .flatMap((match) => (match[1] ?? '').split('\n'))
      .map((line) => line.trim())
      .filter((line) => line.endsWith(','))
      .map((line) => line.slice(0, -1).split('::').at(-1) ?? ''),
  );
}

describe('Tauri authority boundary', () => {
  it('registers every WebView invoke and exposes no unregistered fallback', () => {
    const registered = registeredCommands();
    const invoked = invokedCommands();
    expect(invoked.size).toBeGreaterThan(30);
    expect([...invoked].filter((command) => !registered.has(command))).toEqual([]);
    expect(registered).not.toContain('shell_execute');
    expect(registered).not.toContain('read_arbitrary_file');
    expect(registered).not.toContain('http_request');
  });

  it('lets the main window listen, unlisten and be dragged, and nothing else', () => {
    const capability = JSON.parse(
      readFileSync(resolve(root, 'src-tauri/capabilities/default.json'), 'utf8'),
    ) as { windows: string[]; permissions: string[] };
    expect(capability.windows).toEqual(['main']);
    expect(capability.permissions).toEqual([
      'core:event:allow-listen',
      'core:event:allow-unlisten',
      'core:window:allow-start-dragging',
      'core:window:allow-internal-toggle-maximize',
    ]);
  });

  it('uses the exact restrictive content policies, in the app and in development', () => {
    const config = JSON.parse(
      readFileSync(resolve(root, 'src-tauri/tauri.conf.json'), 'utf8'),
    ) as {
      app: { withGlobalTauri: boolean; security: { csp: string }; windows: unknown[] };
    };
    const policy = (connections: string) =>
      [
        "default-src 'none'",
        "script-src 'self'",
        "script-src-attr 'none'",
        "style-src 'self'",
        "style-src-attr 'none'",
        "img-src 'self'",
        "font-src 'self'",
        `connect-src ${connections}`,
        "object-src 'none'",
        "frame-src 'none'",
        "child-src 'none'",
        "worker-src 'none'",
        "media-src 'none'",
        "manifest-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
      ].join('; ');
    expect(config.app.withGlobalTauri).toBe(false);
    expect(config.app.windows).toHaveLength(1);
    expect(config.app.security.csp).toBe(policy('ipc: http://ipc.localhost'));
    const headers = viteConfig.server?.headers as Record<string, string>;
    expect(headers['Content-Security-Policy']).toBe(policy("'none'"));
  });
});
