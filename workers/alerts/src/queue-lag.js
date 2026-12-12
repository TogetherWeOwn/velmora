const BINDING = /^(POST|VERIFY)_Q[2-8]?$/;
const TIMEOUT_MS = 2500;

async function age(binding, now) {
  if (typeof binding?.metrics !== "function") return null;
  let timer;
  try {
    const result = await Promise.race([
      binding.metrics(),
      new Promise((resolve) => { timer = setTimeout(resolve, TIMEOUT_MS); }),
    ]);
    if (!Number.isSafeInteger(result?.backlogCount) || result.backlogCount < 0) return null;
    if (result.backlogCount === 0) return 0;
    const timestamp = result.oldestMessageTimestamp;
    const ms = timestamp instanceof Date ? timestamp.getTime() : timestamp;
    return Number.isSafeInteger(ms) && ms > 0 ? Math.max(0, now - ms) : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function readQueueLag(env, now) {
  if (!env.QUEUE_LAG_BINDINGS?.trim()) return [];
  const names = env.QUEUE_LAG_BINDINGS.split(",").map((name) => name.trim());
  if (names.some((name) => !BINDING.test(name)) || new Set(names).size !== names.length) {
    throw new Error("Invalid queue lag bindings");
  }

  const limits = {
    POST: Number(env.QUEUE_LAG_POST_SECONDS),
    VERIFY: Number(env.QUEUE_LAG_VERIFY_SECONDS),
  };
  const kinds = [...new Set(names.map((name) => name.split("_")[0]))];
  if (kinds.some((kind) => !Number.isSafeInteger(limits[kind]) || limits[kind] < 1)) {
    throw new Error("Invalid queue lag threshold");
  }

  return Promise.all(kinds.map(async (kind) => {
    const shards = names.filter((name) => name.startsWith(kind + "_")).sort();
    if (shards.some((name, index) => name !== `${kind}_Q${index === 0 ? "" : index + 1}`)) {
      throw new Error("Non-contiguous queue lag bindings");
    }
    const readings = await Promise.all(shards.map((name) => age(env[name], now)));
    const oldest = Math.floor(Math.max(0, ...readings) / 1000);
    return { kind: kind.toLowerCase(), oldest, limit: limits[kind], missing: readings.includes(null) };
  }));
}
