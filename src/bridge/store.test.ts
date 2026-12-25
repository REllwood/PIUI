import { describe, expect, it, vi } from 'vitest';
import { productFixture } from '../domain/fixtures';
import { BridgeStore } from './store';

describe('BridgeStore', () => {
  it('merges a patch into new state and tells each subscriber once', () => {
    const store = new BridgeStore(productFixture);
    const listener = vi.fn();
    const unsubscribe = store.subscribe(listener);
    const before = store.getSnapshot();

    store.updateLocalFixture({ turnStatus: 'complete' });
    expect(listener).toHaveBeenCalledTimes(1);
    expect(store.getSnapshot()).not.toBe(before);
    expect(before.product.turnStatus).toBe(productFixture.turnStatus);
    expect(store.getSnapshot().product).toEqual({ ...productFixture, turnStatus: 'complete' });

    unsubscribe();
    store.updateLocalFixture({ turnStatus: 'streaming' });
    expect(listener).toHaveBeenCalledTimes(1);
  });
});
