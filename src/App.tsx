import { lazy, Suspense, type ComponentType } from 'react';
import { LoadingLabel } from './components/primitives/LoadingLabel';

const ProductionApp = lazy(() =>
  import('./app/ProductionApp').then((module) => ({ default: module.ProductionApp })),
);

// Sample-data views for development and browser tests. The compile-time guard
// lets a production build drop them entirely.
const fixtures = new Map<string | null, ComponentType>(
  import.meta.env.DEV
    ? [
        ['product', lazy(() => import('./testing/FixtureProductionApp'))],
        ['onboarding', lazy(() => import('./testing/FixtureOnboardingApp'))],
        ['markdown', lazy(() => import('./testing/FixtureMarkdownApp'))],
      ]
    : [],
);

export function App() {
  const fixture = new URLSearchParams(window.location.search).get('fixture');
  const View = fixtures.get(fixture) ?? ProductionApp;
  return (
    <Suspense
      fallback={
        <main className="startup-status" role="status">
          <LoadingLabel>Loading PIUI…</LoadingLabel>
        </main>
      }
    >
      <View />
    </Suspense>
  );
}
