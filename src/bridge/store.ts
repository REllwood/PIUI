import type { ProductSnapshot } from '../domain/types';
import { emptyProductSnapshot, productFixture } from '../domain/fixtures';

export type BridgeStoreState = Readonly<{ product: ProductSnapshot }>;

type Listener = () => void;

/** Holds the product state the interface renders and tells subscribers when it changes. */
export class BridgeStore {
  #state: BridgeStoreState;
  #listeners = new Set<Listener>();

  constructor(product: ProductSnapshot = initialProduct()) {
    this.#state = Object.freeze({ product });
  }

  getSnapshot = (): BridgeStoreState => this.#state;

  subscribe = (listener: Listener): (() => void) => {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  };

  updateLocalFixture(patch: Partial<ProductSnapshot>): void {
    this.#state = Object.freeze({ product: Object.freeze({ ...this.#state.product, ...patch }) });
    for (const listener of this.#listeners) listener();
  }
}

function initialProduct(): ProductSnapshot {
  const fixtureRequested =
    import.meta.env.DEV &&
    typeof window !== 'undefined' &&
    new URLSearchParams(window.location.search).has('fixture');
  return fixtureRequested ? productFixture : emptyProductSnapshot;
}

export const productionBridgeStore = new BridgeStore();
