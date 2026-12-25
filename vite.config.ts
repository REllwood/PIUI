import react from '@vitejs/plugin-react';
import { configDefaults, defineConfig } from 'vitest/config';

// The development server applies the same deny-by-default policy as the app. It
// has no native bridge to reach, so it allows no connections at all.
const contentSecurityPolicy = [
  "default-src 'none'",
  "script-src 'self'",
  "script-src-attr 'none'",
  "style-src 'self'",
  "style-src-attr 'none'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'none'",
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

export default defineConfig({
  plugins: [
    react(),
    {
      // The hot-reload client needs a socket that the policy forbids.
      name: 'piui-no-hot-reload-client',
      transformIndexHtml: {
        order: 'post',
        handler(html) {
          return html.replace(/\s*<script type="module" src="\/@vite\/client"><\/script>\s*/, '\n');
        },
      },
    },
  ],
  clearScreen: false,
  server: {
    host: '127.0.0.1',
    port: 1420,
    strictPort: true,
    hmr: false,
    ws: false,
    headers: {
      'Content-Security-Policy': contentSecurityPolicy,
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
    },
  },
  envPrefix: ['VITE_', 'TAURI_'],
  build: {
    target: 'safari15',
    minify: 'oxc',
    sourcemap: false,
  },
  test: {
    // Git worktrees kept under .claude hold their own copies of every test.
    exclude: [...configDefaults.exclude, '.claude/**'],
  },
});
