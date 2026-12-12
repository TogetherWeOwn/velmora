import assert from "node:assert/strict";
import test from "node:test";
import { FanoutOutput } from "../src/fanout.mjs";

test("a disconnect cancels an unread child and aborts output without waiting for cleanup", { timeout: 1000 }, async () => {
  const client = new AbortController();
  const output = new FanoutOutput(new WritableStream(), client.signal);
  let cancelled = false;
  const body = new ReadableStream({
    cancel() {
      cancelled = true;
      return new Promise(() => {});
    },
  });
  await output.fetch({ fetch: () => new Response(body) }, "https://fanout.test", {});
  client.abort();
  await assert.rejects(output.writer.closed);
  assert.equal(cancelled, true);
});

test("discard initiates cancellation without returning a pending promise", () => {
  const client = new AbortController();
  const output = new FanoutOutput(new WritableStream(), client.signal);
  let cancelled = false;
  const body = new ReadableStream({
    cancel() {
      cancelled = true;
      return new Promise(() => {});
    },
  });
  assert.equal(output.discard(body), undefined);
  assert.equal(cancelled, true);
  return output.close();
});

test("a pending fetch rejects on disconnect and cancels a late child body", { timeout: 1000 }, async () => {
  const client = new AbortController();
  const output = new FanoutOutput(new WritableStream(), client.signal);
  let childSignal;
  let answer;
  const late = new Promise((resolve) => { answer = resolve; });
  const binding = {
    fetch(_url, init) {
      childSignal = init.signal;
      return late;
    },
  };
  const pending = output.fetch(binding, "https://fanout.test", {});
  client.abort();
  await assert.rejects(pending);
  assert.equal(childSignal.aborted, true);
  let cancelled = false;
  answer(new Response(new ReadableStream({
    cancel() { cancelled = true; },
  })));
  await late;
  assert.equal(cancelled, true);
});
