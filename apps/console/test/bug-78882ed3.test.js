import assert from "node:assert/strict";
import { test } from "node:test";
import { handle } from "../src/worker.js";
import { NOW, env, fakeUpstream, makeIssuer } from "./helpers.js";

const issuer = await makeIssuer();
const token = await issuer.token();
const size = 16 * 1024 * 1024 + 1;

function storage(lastCache) {
  const first = { seq: 0, stage: "done", safety_state: "released", cache: "present" };
  return fakeUpstream(({ method, url }) => {
    switch (`${method} ${url.pathname}`) {
      case "GET /":
        return new Response("<ListAllMyBucketsResult><Buckets><Bucket><Name>files</Name></Bucket></Buckets></ListAllMyBucketsResult>");
      case "GET /files":
        return new Response(`<ListBucketResult><IsTruncated>false</IsTruncated>
          <Contents><Key>video.bin</Key><Size>${size}</Size></Contents></ListBucketResult>`);
      case "HEAD /files/video.bin":
        return new Response(null, { headers: { "content-length": String(size) } });
      case "GET /_admin/objects/files/video.bin":
        return Response.json({
          generation: "g1", state: "live", size,
          extents: [first, { ...first, seq: 1, cache: lastCache }],
        });
      default:
        assert.fail(`Unexpected request: ${method} ${url.pathname}`);
    }
  });
}

class Element {
  children = [];
  dataset = {};
  constructor(tag) { this.tag = tag; }
  addEventListener(event, handler) { this[event] = handler; }
  setAttribute() {}
  append(child) { this.children.push(child); }
  replaceChildren(...children) { this.children = children; }
  showModal() { this.close(); }
  get textContent() { return this.children.map((c) => c.textContent ?? c).join(""); }
  set textContent(text) { this.replaceChildren(text); }
  querySelectorAll(tag) {
    return this.children.filter((c) => c instanceof Element).flatMap((c) =>
      c.tag === tag ? [c] : c.querySelectorAll(tag));
  }
}

async function infoBadge(t, lastCache) {
  const bindings = env(storage(lastCache));
  t.mock.method(globalThis, "fetch", (path, init) => {
    const request = new Request(new URL(path, "https://files.example.test"), init);
    request.headers.set("cf-access-jwt-assertion", token);
    return handle(request, bindings, { fetchCerts: issuer.fetchCerts, now: () => NOW });
  });

  const elements = {};
  const get = (id) => elements[id] ??= new Element();
  const document = { getElementById: get, createElement: (tag) => new Element(tag) };
  Object.assign(globalThis, { document, window: new Element(), Node: Element, location: { hash: "#/files" } });
  t.after(() => {
    for (const key of ["document", "window", "Node", "location"]) delete globalThis[key];
  });

  const listed = new Promise((resolve) => {
    get("rows").replaceChildren = (...rows) => {
      if (rows.length) resolve(rows[0]);
    };
  });
  await import(`../public/app.js?cache=${lastCache}`);
  const row = await listed;
  await row.querySelectorAll("button").find((button) => button.textContent === "Info").click();

  const content = get("dialog-content");
  assert.equal(get("dialog-title").textContent, "video.bin");
  const rows = content.querySelectorAll("tbody")[0].querySelectorAll("tr");
  assert.deepEqual(rows.map((r) => r.querySelectorAll("td")[3].textContent), ["present", lastCache]);
  return content.querySelectorAll("span")[0].textContent;
}

test("Info labels an archived file as cached when both extents are present", async (t) => {
  assert.equal(await infoBadge(t, "present"), "stored (archived + cached)");
});

test("bug 78882ed3: Info should not label an archived file as cached when its last extent is absent", async (t) => {
  const badge = await infoBadge(t, "absent");
  assert.match(badge, /^stored\b/);
  t.diagnostic(`Info badge: ${badge}`);
  const actual = badge.includes("+ cached");
  const expected = false;
  assert.deepEqual(actual, expected, "bug 78882ed3");
});
