import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const root = resolve(import.meta.dirname, '../..');
const componentPath = resolve(root, 'src/security/MarkdownRenderer.tsx');
const policyPath = resolve(root, 'src/security/markdownPolicy.ts');
const highlighterPath = resolve(root, 'src/security/shikiHighlighter.ts');

function source(path: string): string {
  return readFileSync(path, 'utf8');
}

describe('Markdown static containment', () => {
  it('has no raw-HTML sink, Shiki HTML path, Tauri import or parser-prop spread', () => {
    const securitySource = `${source(componentPath)}\n${source(policyPath)}\n${source(highlighterPath)}`;
    const forbidden = [
      ['dangerous HTML React property', 'dangerously' + 'SetInnerHTML'],
      ['raw HTML plugin', 'rehype' + '-raw'],
      ['DOM HTML parser', 'DOM' + 'Parser'],
      ['HTML fragment parser', 'createContextual' + 'Fragment'],
      ['Shiki HTML API', 'codeTo' + 'Html'],
      ['Tauri API import', '@tauri-apps/' + 'api'],
      ['generic native invocation', 'invo' + 'ke('],
      ['browser popup', 'window.' + 'open'],
    ] as const;
    for (const [label, value] of forbidden) {
      expect(securitySource, label).not.toContain(value);
    }
    expect(securitySource).not.toMatch(/\{\s*\.\.\./);
    expect(securitySource).not.toMatch(/\b(?:node|props|rest)\s*[,}]/);
  });

  it('keeps raw HTML sinks out of every React source file', () => {
    const directories = [resolve(root, 'src'), resolve(root, 'tests/e2e')];
    const queue = [...directories];
    while (queue.length > 0) {
      const directory = queue.pop();
      if (!directory) break;
      for (const entry of readdirSync(directory, { withFileTypes: true })) {
        const path = resolve(directory, entry.name);
        if (entry.isDirectory()) queue.push(path);
        else if (/\.(?:tsx|ts)$/.test(entry.name) && !entry.name.endsWith('.test.ts')) {
          expect(source(path), path).not.toContain('dangerously' + 'SetInnerHTML');
        }
      }
    }
  });

  it('keeps test fixtures and test hooks out of the production renderer', () => {
    const renderer = `${source(componentPath)}\n${source(resolve(root, 'src/components/markdown/SafeMarkdown.tsx'))}`;
    expect(renderer).not.toContain('tests/fixtures');
    expect(renderer).not.toContain('__PIUI_MARKDOWN_HARNESS__');
  });
});
