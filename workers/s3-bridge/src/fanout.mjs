function cancelBody(body) {
  void body?.cancel().catch(() => {});
}

export class FanoutOutput {
  constructor(writable, clientSignal) {
    this.writer = writable.getWriter();
    this.controller = new AbortController();
    this.unread = new Set();
    // Workerd can leave writer.closed pending on disconnect while the
    // writer is idle, for example when a child is waiting on R2.
    const disconnect = () => { void this.abort(); };
    const detach = () => clientSignal.removeEventListener('abort', disconnect);
    this.writer.closed.then(detach, () => {
      detach();
      this.cancelInputs();
    });
    clientSignal.addEventListener('abort', disconnect, {once: true});
    if (clientSignal.aborted) disconnect();
  }

  cancelInputs() {
    this.controller.abort();
    for (const body of this.unread) cancelBody(body);
    this.unread.clear();
  }

  async fetch(binding, url, init) {
    const {signal} = this.controller;
    signal.throwIfAborted();
    let stop;
    const stopped = new Promise((_, reject) => {
      stop = () => reject(signal.reason);
      signal.addEventListener('abort', stop, {once: true});
    });
    const request = async () => {
      const response = await binding.fetch(url, {...init, signal});
      // Fetch may resolve after cancellation even when the signal was passed.
      const body = response.body;
      if (signal.aborted) {
        cancelBody(body);
        signal.throwIfAborted();
      }
      if (body) this.unread.add(body);
      return response;
    };
    try {
      return await Promise.race([request(), stopped]);
    } finally {
      signal.removeEventListener('abort', stop);
    }
  }

  take(body) {
    this.unread.delete(body);
  }

  async pipe(body, length, record, perChunk) {
    const {signal} = this.controller;
    signal.throwIfAborted();
    const reader = body.getReader({mode: 'byob'});
    this.take(body);
    const stop = () => { void reader.cancel().catch(() => {}); };
    signal.addEventListener('abort', stop, {once: true});
    let total = 0;
    try {
      const cap = 64 * 1024;
      let view = new Uint8Array(cap);
      for (;;) {
        const {value, done} = await reader.readAtLeast(cap, view);
        signal.throwIfAborted();
        if (value?.byteLength) {
          const bytes = value.byteLength;
          if (bytes > length - total) throw new Error('long sub-range');
          await this.writer.write(value);
          total += bytes;
          if (perChunk) record(bytes);
        }
        if (done) {
          if (total !== length) throw new Error('short sub-range');
          return;
        }
        view = new Uint8Array(value.buffer);
      }
    } catch (error) {
      stop();
      throw error;
    } finally {
      signal.removeEventListener('abort', stop);
      reader.releaseLock();
      if (!perChunk && total) record?.(total);
    }
  }

  discard(body) {
    this.take(body);
    cancelBody(body);
  }

  async refusal(body, cap) {
    const {signal} = this.controller;
    signal.throwIfAborted();
    const reader = body.getReader();
    this.take(body);
    const stop = () => { void reader.cancel().catch(() => {}); };
    signal.addEventListener('abort', stop, {once: true});
    const bytes = new Uint8Array(cap);
    let total = 0;
    try {
      while (total < cap) {
        const {value, done} = await reader.read();
        if (done) break;
        const chunk = value.subarray(0, cap - total);
        bytes.set(chunk, total);
        total += chunk.byteLength;
      }
    } catch {
      // Keep any of the error document already read.
    } finally {
      signal.removeEventListener('abort', stop);
      stop();
      reader.releaseLock();
    }
    return bytes.subarray(0, total);
  }

  async close() {
    await this.writer.close();
  }

  async abort() {
    this.cancelInputs();
    await this.writer.abort('sub-range failed').catch(() => {});
  }
}
