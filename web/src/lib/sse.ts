import type { Snapshot, StreamState } from './types.ts';

/** Opens an SSE connection to /api/events and returns a cleanup function. */
export function connectEvents(
  onSnapshot: (snap: Snapshot) => void,
  onStateChange: (state: StreamState) => void,
  onError?: () => void,
): () => void {
  onStateChange('connecting');

  const es = new EventSource('/api/events');

  const handleOpen = (): void => {
    onStateChange('live');
  };

  const handleSnapshot = (event: Event): void => {
    const message = event as MessageEvent<string>;
    try {
      const snap = JSON.parse(message.data) as Snapshot;
      onSnapshot(snap);
      onStateChange('live');
    } catch {
      // Ignore malformed SSE payloads rather than crashing the stream listener.
    }
  };

  const handleError = (): void => {
    onStateChange('reconnecting');
    onError?.();
  };

  es.addEventListener('open', handleOpen);
  es.addEventListener('snapshot', handleSnapshot);
  es.addEventListener('error', handleError);

  return () => {
    es.removeEventListener('open', handleOpen);
    es.removeEventListener('snapshot', handleSnapshot);
    es.removeEventListener('error', handleError);
    es.close();
  };
}
