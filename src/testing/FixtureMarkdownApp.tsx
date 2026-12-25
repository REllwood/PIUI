import hostileFixture from '../../tests/fixtures/markdown/hostile.md?raw';
import { MarkdownRenderer } from '../security/MarkdownRenderer';

type MarkdownHarness = Readonly<{
  markdown?: string;
  complete?: boolean;
  openExternal?: (canonicalUrl: string) => void;
}>;

declare global {
  interface Window {
    __PIUI_MARKDOWN_HARNESS__?: MarkdownHarness;
  }
}

/** Renders the hostile sample, or whatever a browser test supplies, as a message. */
export default function FixtureMarkdownApp() {
  const harness = window.__PIUI_MARKDOWN_HARNESS__;
  return (
    <main>
      <MarkdownRenderer
        markdown={harness?.markdown ?? hostileFixture}
        openExternal={(target) => harness?.openExternal?.(target.canonicalUrl)}
        complete={harness?.complete}
      />
    </main>
  );
}
