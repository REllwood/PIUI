import { describe, expect, it } from 'vitest';
import type { ProtocolEnvelope } from '@piui/protocol';
import { ProtocolDecoder } from '@piui/protocol/codec';
import { SidecarRouter } from '../../sidecar/src/bridge/router';

describe('correlation and sequencing', () => {
  it('returns one idempotent sidecar response for a repeated request', () => {
    const router = new SidecarRouter();
    const request = {
      version: 1,
      kind: 'request',
      id: 'r1',
      sequence: 1,
      payload: { method: 'status' },
    } as ProtocolEnvelope;
    const first = router.idempotent(request, () =>
      router.next('response', 'reply', { ok: true }, request.id),
    );
    const second = router.idempotent(request, () =>
      router.next('response', 'wrong', {}, request.id),
    );
    expect(second.payload).toEqual(first.payload);
    expect(second.correlationId).toBe(first.correlationId);
    expect(second.id).not.toBe(first.id);
    expect(first.id).toMatch(/^sidecar-\d+$/);
    expect(second.id).toMatch(/^sidecar-\d+$/);
    expect(second.id.length).toBeLessThanOrEqual(128);
    expect(second.sequence).toBeGreaterThan(first.sequence);
    expect(router.currentSequence).toBe(2);
  });

  it('retains bounded authoritative stream state for snapshot recovery', () => {
    const router = new SidecarRouter();
    router.next('event', 'ignored', { eventType: 'stream.delta', text: 'Planning ' }, 'stream-1');
    router.next('event', 'ignored', { eventType: 'stream.delta', text: 'safely' }, 'stream-1');
    router.next(
      'event',
      'ignored',
      { eventType: 'stream.cancelled', terminal: 'cancelled' },
      'stream-1',
    );
    expect(router.currentState).toEqual({
      status: 'ready',
      streams: { 'stream-1': { text: 'Planning safely', terminal: 'cancelled' } },
    });

    const bounded = new SidecarRouter();
    bounded.next(
      'event',
      'ignored',
      { eventType: 'stream.delta', text: 'x'.repeat(9_000) },
      'long-stream',
    );
    const longStream = (bounded.currentState.streams as Record<
      string,
      { text: string; truncated?: true }
    >)['long-stream'];
    expect(longStream.text).toHaveLength(8_192);
    expect(longStream.truncated).toBe(true);
    for (let index = 0; index < 32; index += 1) {
      bounded.next(
        'event',
        'ignored',
        { eventType: 'stream.delta', text: String(index) },
        `stream-${index}`,
      );
    }
    const boundedStreams = bounded.currentState.streams as Record<
      string,
      { text: string; truncated?: true }
    >;
    expect(Object.keys(boundedStreams)).toHaveLength(32);
    expect(boundedStreams['long-stream']).toBeUndefined();
  });

  it('replays a completed request through the real decoder without reusing an envelope id', () => {
    const decoder = new ProtocolDecoder();
    const router = new SidecarRouter();
    const line = `${JSON.stringify({
      version: 1,
      kind: 'request',
      id: 'repeat-status',
      sequence: 1,
      payload: { method: 'status' },
    })}\n`;
    const firstRequest = decoder.decode(line);
    const firstReply = router.idempotent(firstRequest, () =>
      router.next('response', 'status-reply', { status: 'ready' }, firstRequest.id),
    );
    decoder.acknowledge(firstRequest.id);
    const replayRequest = decoder.decode(line);
    const replayReply = router.idempotent(replayRequest, () => {
      throw new Error('completed request effect ran twice');
    });
    expect(replayReply.payload).toEqual(firstReply.payload);
    expect(replayReply.id).not.toBe(firstReply.id);
  });
});
