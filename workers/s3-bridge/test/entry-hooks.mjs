const STUBS = {
  "cloudflare:workers": new URL("./stub-workers.mjs", import.meta.url).href,
  "./build/index.js": new URL("./stub-bridge.mjs", import.meta.url).href,
};

export async function resolve(specifier, context, next) {
  if (specifier in STUBS && (specifier !== "./build/index.js" || context.parentURL?.endsWith("/entry.mjs"))) {
    return { url: STUBS[specifier], shortCircuit: true };
  }
  return next(specifier, context);
}
