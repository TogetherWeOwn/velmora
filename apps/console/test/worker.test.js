import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { adoptAllowed, adoptEnabled, handle } from "../src/worker.js";
import { createClient, UpstreamError } from "../src/s3.js";
import { EMPTY_SHA256, sha256Base64, sha256Hex, sign } from "../src/sigv4.js";
import { ADMIN, EMAIL, NOW, SECRET, env, fakeUpstream, makeIssuer } from "./helpers.js";

const issuer = await makeIssuer();
const ORIGIN = "https://files.example.test";

async function call(up, path, { method = "GET", headers = {}, body, origin = ORIGIN } = {}, extraEnv = {}) {
  const h = { "cf-access-jwt-assertion": await issuer.token(), ...headers };
  if (origin && method !== "GET" && method !== "HEAD") h.origin = origin;
  if (body !== undefined && typeof body === "object" && !(body instanceof Uint8Array)) {
    body = JSON.stringify(body);
    h["content-type"] = "application/json";
  }
  if (body !== undefined && !h["content-length"]) h["content-length"] = String(typeof body === "string" ? Buffer.byteLength(body) : body.length);
  const req = new Request(ORIGIN + path, { method, headers: h, body });
  return handle(req, env(up, extraEnv), { fetchCerts: issuer.fetchCerts, now: () => NOW });
}

async function assertSigned(c, payloadHash) {
  const auth = c.headers.authorization;
  const m = auth.match(/^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/auto\/s3\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$/);
  assert.ok(m, auth);
  assert.equal(m[1], "AKVLTESTTESTTESTTEST");
  assert.equal(c.headers["x-amz-content-sha256"], payloadHash);
  const signed = m[3].split(";");
  for (const name of Object.keys(c.headers)) {
    if (name.startsWith("x-amz-") || ["range", "content-type", "if-none-match", "if-match"].includes(name)) {
      assert.ok(signed.includes(name), `${name} must be signed`);
    }
  }
  const headers = {};
  for (const n of signed) if (n !== "host" && n !== "x-amz-date" && n !== "x-amz-content-sha256") headers[n] = c.headers[n];
  const query = [...c.url.searchParams.entries()];
  const again = await sign({
    method: c.method,
    host: c.url.host,
    path: c.url.pathname,
    query,
    headers,
    payloadHash,
    accessKeyId: "AKVLTESTTESTTESTTEST",
    secretAccessKey: SECRET,
    region: "auto",
    now: NOW,
  });
  assert.equal(again.signature, m[4]);
  assert.ok(!JSON.stringify(c.headers).includes(SECRET));
}

test("ListBuckets is signed with the console key and parsed", async () => {
  const up = fakeUpstream(
    () =>
      new Response(
        "<ListAllMyBucketsResult><Buckets><Bucket><Name>files</Name><CreationDate>2026-11-01T00:00:00Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>",
      ),
  );
  const res = await call(up, "/api/buckets");
  assert.equal(res.status, 200);
  assert.deepEqual((await res.json()).buckets, [{ name: "files", created: "2026-11-01T00:00:00Z" }]);
  const c = up.calls[0];
  assert.equal(c.url.href, "https://s3.example.test/");
  assert.equal(c.headers["x-amz-date"], "20261116T120000Z");
  assert.equal(c.headers.host, "s3.example.test");
  await assertSigned(c, EMPTY_SHA256);
});

test("unexpected upstream failures log only a fixed event", async (t) => {
  const log = t.mock.method(console, "log", () => {});
  const up = fakeUpstream(() => {
    const failure = new Error("synthetic-body-marker");
    failure.name = "synthetic-object-key-marker";
    throw failure;
  });
  const res = await call(up, "/api/buckets?X-Amz-Signature=synthetic-signature", {
    headers: { authorization: "Bearer synthetic-auth-marker" },
  });

  assert.equal(res.status, 500);
  assert.deepEqual(log.mock.calls.map(({ arguments: args }) => args), [
    [JSON.stringify({ event: "api-error" })],
  ]);
});

test("asset failures do not expose the binding exception", async () => {
  const ASSETS = { async fetch() { throw new Error("private-key owner@example.invalid token-marker"); } };
  const res = await call(fakeUpstream(), "/app.js", {}, { ASSETS });
  assert.equal(res.status, 500);
  assert.doesNotMatch(await res.text(), /private-key|owner@example|token-marker/);
});

test("upstream details stay in the API response and out of exception messages and stacks", async () => {
  const detail = { error: "Refused", message: "private-bucket/private-key" };
  const upstream = fakeUpstream(() => Response.json(detail, { status: 403 }));
  const client = createClient({ upstream, host: "s3.example.test", adminToken: ADMIN });
  await assert.rejects(client.status(), (error) => {
    assert.ok(error instanceof UpstreamError);
    assert.doesNotMatch(error.message, /private-/);
    assert.doesNotMatch(error.stack, /private-/);
    return true;
  });
  const res = await call(upstream, "/api/status");
  assert.equal(res.status, 403);
  assert.deepEqual(await res.json(), detail);
});

const emptyListing = "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";

test("an empty folder requires an explicit last page from S3", async () => {
  const list = (xml) => call(fakeUpstream(() => new Response(xml)), "/api/list?bucket=files");
  assert.deepEqual(await (await list(emptyListing)).json(), { folders: [], files: [], truncated: false, next: null });
  for (const xml of [null, "", "  \n", "<ListBucketResult/>", emptyListing.replace("false", "7")]) {
    const res = await list(xml);
    assert.equal(res.status, 502);
    assert.equal((await res.json()).error, "IncompleteListing");
  }
});

test("ListObjectsV2 sends a signed, encoded query and decodes url-encoded keys", async () => {
  const up = fakeUpstream(
    () =>
      new Response(
        `<ListBucketResult><EncodingType>url</EncodingType><Prefix>a%20b/</Prefix><IsTruncated>true</IsTruncated>` +
          `<NextContinuationToken>tok/=+</NextContinuationToken>` +
          `<Contents><Key>a%20b/%C3%BC%26.txt</Key><Size>5</Size><LastModified>2026-11-16T00:00:00Z</LastModified><ETag>&quot;e&quot;</ETag></Contents>` +
          `<CommonPrefixes><Prefix>a%20b/sub/</Prefix></CommonPrefixes></ListBucketResult>`,
      ),
  );
  const res = await call(up, "/api/list?bucket=files&prefix=" + encodeURIComponent("a b/"));
  const out = await res.json();
  assert.deepEqual(out.folders, ["a b/sub/"]);
  assert.deepEqual(out.files, [{ key: "a b/ü&.txt", size: 5, modified: "2026-11-16T00:00:00Z", etag: '"e"' }]);
  assert.equal(out.next, "tok/=+");
  const c = up.calls[0];
  assert.equal(c.url.pathname, "/files");
  assert.equal(c.url.searchParams.get("delimiter"), "/");
  await assertSigned(c, EMPTY_SHA256);
});

test("download forwards a single Range, signs it, and streams the answer as an attachment", async () => {
  const up = fakeUpstream(
    () =>
      new Response("hello", {
        status: 206,
        headers: { "content-range": "bytes 0-4/100", "content-length": "5", "content-type": "text/html", etag: '"x"' },
      }),
  );
  const res = await call(up, "/api/download?bucket=files&key=" + encodeURIComponent("dir/ä b.html"), {
    headers: { range: "bytes=0-4" },
  });
  assert.equal(res.status, 206);
  assert.equal(await res.text(), "hello");
  assert.equal(res.headers.get("content-range"), "bytes 0-4/100");
  assert.equal(res.headers.get("content-type"), "application/octet-stream");
  assert.match(res.headers.get("content-disposition"), /^attachment; filename="_ b.html"; filename\*=UTF-8''%C3%A4%20b\.html$/);
  assert.match(res.headers.get("content-security-policy"), /sandbox/);
  const c = up.calls[0];
  assert.equal(c.url.pathname, "/files/dir/%C3%A4%20b.html");
  assert.equal(c.headers.range, "bytes=0-4");
  await assertSigned(c, EMPTY_SHA256);
});

test("download does not forward a multi-range header", async () => {
  const up = fakeUpstream(() => new Response("all"));
  await call(up, "/api/download?bucket=files&key=k", { headers: { range: "bytes=0-1,5-6" } });
  assert.equal(up.calls[0].headers.range, undefined);
});

test("download body is the upstream stream, not a buffered copy", async () => {
  let pulled = 0;
  const stream = new ReadableStream({
    pull(ctrl) {
      pulled++;
      if (pulled > 3) ctrl.close();
      else ctrl.enqueue(new Uint8Array(4));
    },
  });
  const upstream = { calls: [], fetch: async () => new Response(stream) };
  const res = await call(upstream, "/api/download?bucket=files&key=k");
  assert.ok(pulled <= 2, `pulled ${pulled}`);
  assert.equal((await res.arrayBuffer()).byteLength, 12);
});

test("part upload is UNSIGNED-PAYLOAD, carries its length and refuses more than 16 MiB", async () => {
  const up = fakeUpstream(() => new Response("", { headers: { etag: '"p1"' } }));
  const body = new Uint8Array(1024).fill(7);
  const res = await call(up, "/api/mpu/part?bucket=files&key=big.bin&uploadId=abc-1&partNumber=3", { method: "PUT", body });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { etag: '"p1"' });
  const c = up.calls[0];
  assert.equal(c.url.search, "?partNumber=3&uploadId=abc-1");
  assert.equal(c.body.length, 1024);
  await assertSigned(c, "UNSIGNED-PAYLOAD");

  const big = await call(up, "/api/mpu/part?bucket=files&key=big.bin&uploadId=abc-1&partNumber=4", {
    method: "PUT",
    headers: { "content-length": String(16 * 1024 * 1024 + 1) },
    body: new Uint8Array(1),
  });
  assert.equal(big.status, 400);
  assert.equal(up.calls.length, 1);
});

test("complete sends signed XML with its real payload hash", async () => {
  const up = fakeUpstream(() => new Response("<CompleteMultipartUploadResult><ETag>&quot;m-2&quot;</ETag></CompleteMultipartUploadResult>"));
  const res = await call(up, "/api/mpu/complete", {
    method: "POST",
    body: { bucket: "files", key: "big.bin", uploadId: "abc-1", parts: [{ partNumber: 1, etag: '"a1"' }, { partNumber: 2, etag: '"a2"' }] },
  });
  assert.deepEqual(await res.json(), { etag: '"m-2"' });
  const c = up.calls[0];
  const xml = new TextDecoder().decode(c.body);
  assert.match(xml, /<Part><PartNumber>1<\/PartNumber><ETag>&quot;a1&quot;<\/ETag><\/Part>/);
  await assertSigned(c, await sha256Hex(c.body));
});

test("a complete that fails inside a 200 is an error", async () => {
  const up = fakeUpstream(() => new Response("  <Error><Code>InvalidPart</Code><Message>m</Message></Error>"));
  const res = await call(up, "/api/mpu/complete", {
    method: "POST",
    body: { bucket: "files", key: "k", uploadId: "u", parts: [{ partNumber: 1, etag: "a" }] },
  });
  assert.equal(res.status, 502);
  assert.equal((await res.json()).error, "InvalidPart");
});

test("DeleteObjects carries a checksum of its body", async () => {
  const up = fakeUpstream(() => new Response("<DeleteResult></DeleteResult>"));
  const res = await call(up, "/api/delete", { method: "POST", body: { bucket: "files", keys: ["a&b", "c"] } });
  assert.deepEqual(await res.json(), { errors: [] });
  const c = up.calls[0];
  assert.equal(c.url.search, "?delete=");
  assert.match(new TextDecoder().decode(c.body), /<Key>a&amp;b<\/Key>/);
  assert.equal(c.headers["x-amz-checksum-sha256"], await sha256Base64(c.body));
  await assertSigned(c, await sha256Hex(c.body));
});

function moveUpstream({ copyStatus = 200, deleteStatus = 204 } = {}) {
  return fakeUpstream((c) => {
    if (c.method === "HEAD") return new Response(null, { headers: { etag: '"src-1"', "content-length": "3" } });
    if (c.method === "PUT") {
      return copyStatus === 200
        ? new Response("<CopyObjectResult/>")
        : new Response("<Error><Code>PreconditionFailed</Code></Error>", { status: copyStatus });
    }
    return new Response(deleteStatus === 204 ? null : "<Error><Code>PreconditionFailed</Code></Error>", { status: deleteStatus });
  });
}

test("move copies only this version of the source, then deletes only it", async () => {
  const up = moveUpstream();
  const res = await call(up, "/api/move", { method: "POST", body: { bucket: "files", from: "a b.txt", to: "dir/c.txt" } });
  assert.equal(res.status, 200);
  const [head, copy, del] = up.calls;
  assert.equal(head.method, "HEAD");
  assert.equal(copy.method, "PUT");
  assert.equal(copy.url.pathname, "/files/dir/c.txt");
  assert.equal(copy.headers["x-amz-copy-source"], "/files/a%20b.txt");
  assert.equal(copy.headers["x-amz-copy-source-if-match"], '"src-1"');
  assert.equal(copy.headers["if-none-match"], "*");
  await assertSigned(copy, EMPTY_SHA256);
  assert.equal(del.method, "DELETE");
  assert.equal(del.url.pathname, "/files/a%20b.txt");
  assert.equal(del.headers["if-match"], '"src-1"');
  await assertSigned(del, EMPTY_SHA256);
});

test("move onto an existing key is refused and deletes nothing", async () => {
  const up = moveUpstream({ copyStatus: 412 });
  const res = await call(up, "/api/move", { method: "POST", body: { bucket: "files", from: "a", to: "b" } });
  assert.equal(res.status, 409);
  assert.ok(up.calls.every((c) => c.method !== "DELETE"));
});

test("a source replaced during the move is kept", async () => {
  const up = moveUpstream({ deleteStatus: 412 });
  const res = await call(up, "/api/move", { method: "POST", body: { bucket: "files", from: "a", to: "b" } });
  assert.equal(res.status, 409);
  assert.equal((await res.json()).error, "SourceChanged");
});

// A small store: the copy and the delete change it. `failDelete` can answer for
// the delete, and `afterRead` can hold a HEAD answer that was already read.
function moveStore(failDelete, afterRead) {
  const objects = new Map([["a", { etag: '"src-1"', "content-type": "text/plain", "last-modified": "Mon, 16 Nov 2026 12:00:00 GMT" }]]);
  const refuse = (status, code) => new Response(`<Error><Code>${code}</Code></Error>`, { status });
  const up = fakeUpstream(async (c) => {
    const key = c.url.pathname.slice("/files/".length);
    if (c.method === "HEAD") {
      const answer = new Response(null, { status: objects.has(key) ? 200 : 404, headers: objects.get(key) });
      await afterRead?.(key);
      return answer;
    }
    if (c.method === "PUT") {
      const source = objects.get(c.headers["x-amz-copy-source"].slice("/files/".length));
      if (objects.has(key) || source?.etag !== c.headers["x-amz-copy-source-if-match"]) return refuse(412, "PreconditionFailed");
      objects.set(key, { ...source, "last-modified": "Mon, 16 Nov 2026 12:01:00 GMT" });
      return new Response("<CopyObjectResult/>");
    }
    const failure = await failDelete(key);
    if (failure) return refuse(...failure);
    if (objects.has(key) && objects.get(key).etag !== c.headers["if-match"]) return refuse(412, "PreconditionFailed");
    return new Response(null, { status: objects.delete(key) ? 204 : 404 });
  });
  const move = (from = "a", to = "b") => call(up, "/api/move", { method: "POST", body: { bucket: "files", from, to } });
  return { up, objects, move };
}

test("a failed delete is never sent again, and the answer says that the copy exists", async () => {
  for (const failure of [[500, "InternalError"], [503, "SlowDown"], [501, "NotImplemented"], [403, "AccessDenied"], null]) {
    let deletes = 0;
    const { objects, move } = moveStore(() => {
      if (deletes++ > 0) return null;
      if (!failure) throw new Error("connection lost");
      return failure;
    });
    const res = await move();
    assert.equal(res.status, 502);
    const { error, message } = await res.json();
    assert.equal(error, "SourceNotRemoved");
    assert.equal(message, "Copied to b, but the original could not be removed. Compare both files, then delete the one you do not need.");
    assert.deepEqual([...objects.keys()], ["a", "b"]);
    assert.equal(deletes, 1);
  }
});

// The first delete fails. The recheck of `held` is answered only after the other
// name was read and someone else made `change`.
async function moveWithChange(held, change) {
  let deletes = 0;
  let otherRead;
  const other = new Promise((resolve) => (otherRead = resolve));
  const { objects, move } = moveStore(
    () => (deletes++ === 0 ? [503, "SlowDown"] : null),
    async (key) => {
      if (deletes !== 1) return;
      if (key !== held) return otherRead();
      await other;
      change(objects);
    },
  );
  const res = await move();
  return { type: objects.get("a")?.["content-type"], status: res.status, error: (await res.json()).error, deletes };
}

test("a move keeps the original when the copy is removed between the two rechecks", async () => {
  const result = await moveWithChange("a", (objects) => objects.delete("b"));
  assert.deepEqual(result, { type: "text/plain", status: 502, error: "SourceNotRemoved", deletes: 1 });
});

test("a move keeps an edit of the original made between the two rechecks", async () => {
  const result = await moveWithChange("b", (objects) => (objects.get("a")["content-type"] = "text/csv"));
  assert.deepEqual(result, { type: "text/csv", status: 502, error: "SourceNotRemoved", deletes: 1 });
});

test("a move back survives a lost delete reply", async () => {
  let back;
  const { objects, move } = moveStore(async (key) => {
    if (key === "a" && !back) {
      objects.delete(key);
      back = await move("b", "a");
      throw new Error("reply lost");
    }
  });
  const res = await move();
  assert.equal(back.status, 200);
  assert.deepEqual([...objects.keys()], ["a"]);
  assert.equal(res.status, 409);
});

test("a move keeps the source when the copy disappears or is replaced before the recheck", async () => {
  for (const replacement of [null, { etag: '"other"' }]) {
    const { objects, move } = moveStore(() => {
      if (objects.get("b")?.etag !== '"src-1"') return;
      if (replacement) objects.set("b", replacement);
      else objects.delete("b");
      return [503, "SlowDown"];
    });
    const res = await move();
    assert.equal(objects.get("a")?.etag, '"src-1"');
    assert.equal((await res.json()).error, "DestinationChanged");
  }
});

test("a move keeps a replacement with the same bytes and new metadata", async () => {
  for (const [field, value] of [["content-type", "text/csv"], ["x-amz-meta-owner", "new"], ["last-modified", "Mon, 16 Nov 2026 12:02:00 GMT"]]) {
    const { objects, move } = moveStore(() => {
      if (objects.get("a")[field] === value) return;
      objects.get("a")[field] = value;
      return [503, "SlowDown"];
    });
    const res = await move();
    assert.equal(objects.get("a")?.[field], value);
    assert.notEqual(objects.get("b")[field], value);
    assert.equal((await res.json()).error, "SourceChanged");
  }
});

test("a refused delete never advises deleting a newer edit", async () => {
  for (const status of [403, 503]) {
    const { objects, move } = moveStore(() => {
      objects.set("a", { etag: '"edited"' });
      return [status, "Refused"];
    });
    const res = await move();
    assert.equal((await res.json()).error, "SourceChanged");
    assert.equal(objects.get("a").etag, '"edited"');
  }
});

test("a committed delete with a lost reply counts as moved", async () => {
  const { objects, move } = moveStore((key) => {
    objects.delete(key);
    throw new Error("reply lost");
  });
  const res = await move();
  assert.equal(res.status, 200);
  assert.deepEqual([...objects.keys()], ["b"]);
});

test("an ETag alone cannot confirm a move after a delete failure", async () => {
  const { objects, move } = moveStore(() => [503, "SlowDown"]);
  objects.set("a", { etag: '"src-1"' });
  const res = await move();
  assert.equal((await res.json()).error, "MoveUnconfirmed");
  assert.deepEqual([...objects.keys()], ["a", "b"]);
});

test("unfinished uploads are listed across pages, also when one key spans two", async () => {
  const row = (key, id) => `<Upload><Key>${key}</Key><UploadId>${id}</UploadId></Upload>`;
  const twoPages = (idMarker) =>
    fakeUpstream((c) => {
      const q = c.url.searchParams;
      if (!q.has("key-marker")) {
        return new Response(`<Result><IsTruncated>true</IsTruncated><NextKeyMarker>k</NextKeyMarker>${idMarker}${row("k", "u1")}</Result>`);
      }
      // Without an upload id, velmora resumes after every upload of the key.
      const sameKey = q.get("upload-id-marker") === "u1" ? row("k", "u2") : "";
      return new Response(`<Result><IsTruncated>false</IsTruncated>${sameKey}${row("z", "u3")}</Result>`);
    });
  const up = twoPages("<NextUploadIdMarker>u1</NextUploadIdMarker>");
  const out = await (await call(up, "/api/mpu/list?bucket=files")).json();
  assert.deepEqual(out.uploads.map((u) => u.uploadId), ["u1", "u2", "u3"]);
  await assertSigned(up.calls[1], EMPTY_SHA256);

  for (const idMarker of ["", "<NextUploadIdMarker></NextUploadIdMarker>"]) {
    const cut = twoPages(idMarker);
    const res = await call(cut, "/api/mpu/list?bucket=files");
    assert.equal(res.status, 502, idMarker);
    assert.equal((await res.json()).error, "IncompleteListing");
    assert.equal(cut.calls.length, 1);
  }
});

test("a listing velmora leaves unfinished is an error, never a short listing", async () => {
  const page = (rows, marker = "") => `<Result><IsTruncated>true</IsTruncated>${marker}${rows}</Result>`;
  const contents = page("<Contents><Key>a/1</Key><Size>1</Size></Contents>");
  const parts = "<Part><PartNumber>1</PartNumber><ETag>e</ETag><Size>1</Size></Part>";
  const uploads = "<Upload><Key>k</Key><UploadId>u</UploadId></Upload>";
  const mpuParts = `/api/mpu/parts?bucket=files&key=a&uploadId=${"0".repeat(32)}`;
  for (const [path, body] of [
    ["/api/list?bucket=files&prefix=a/&recursive=1", contents],
    [mpuParts, page(parts)],
    [mpuParts, page(parts, "<NextPartNumberMarker>1</NextPartNumberMarker>")],
    ["/api/mpu/list?bucket=files", page(uploads)],
    ["/api/mpu/list?bucket=files", page(uploads, "<NextKeyMarker>k</NextKeyMarker><NextUploadIdMarker>u</NextUploadIdMarker>")],
  ]) {
    const res = await call(fakeUpstream(() => new Response(body)), path);
    assert.equal(res.status, 502, `${path} ${body}`);
    assert.equal((await res.json()).error, "IncompleteListing");
  }
});

test("create bucket: admin create (non-disposable) then grant of the console key", async () => {
  const up = fakeUpstream(() => Response.json({ ok: true }));
  const res = await call(up, "/api/buckets", { method: "POST", body: { name: "photos" } });
  assert.equal(res.status, 200);
  const text = await res.text();
  assert.ok(!text.includes(ADMIN) && !text.includes(SECRET));
  const [create, grant] = up.calls;
  assert.equal(create.url.pathname, "/_admin/buckets");
  assert.equal(create.headers.authorization, `Bearer ${ADMIN}`);
  assert.deepEqual(JSON.parse(new TextDecoder().decode(create.body)), { name: "photos", disposable: false });
  assert.equal(grant.url.pathname, "/_admin/keys/AKVLTESTTESTTESTTEST/grants");
  assert.deepEqual(JSON.parse(new TextDecoder().decode(grant.body)), { bucket: "photos", perm: "rw" });
});

test("invalid bucket names never reach velmora", async () => {
  const up = fakeUpstream(() => Response.json({}));
  for (const name of ["_admin", "UPPER", "a", "x/../y"]) {
    const res = await call(up, "/api/buckets", { method: "POST", body: { name } });
    assert.equal(res.status, 400);
  }
  const res = await call(up, "/api/list?bucket=_admin");
  assert.equal(res.status, 400);
  assert.equal(up.calls.length, 0);
});

test("upstream errors carry no secret and no admin token", async () => {
  const up = fakeUpstream(() => new Response("<Error><Code>AccessDenied</Code><Message>nope</Message></Error>", { status: 403 }));
  const res = await call(up, "/api/list?bucket=files");
  assert.equal(res.status, 403);
  const text = await res.text();
  assert.ok(!text.includes(SECRET) && !text.includes(ADMIN));
});

test("session answers the verified email", async () => {
  const res = await call(fakeUpstream(() => new Response()), "/api/session");
  assert.deepEqual(await res.json(), { email: EMAIL, adopt: false });
});

test("a mutation without Origin is refused", async () => {
  const up = fakeUpstream(() => Response.json({}));
  const res = await call(up, "/api/delete", { method: "POST", body: { bucket: "files", keys: ["a"] }, origin: null });
  assert.equal(res.status, 403);
  assert.equal(up.calls.length, 0);
});

test("a mutation from another origin is refused", async () => {
  const up = fakeUpstream(() => Response.json({}));
  const res = await call(up, "/api/delete", { method: "POST", body: { bucket: "files", keys: ["a"] }, origin: "https://evil.example" });
  assert.equal(res.status, 403);
  const res2 = await call(up, "/api/delete", {
    method: "POST",
    body: { bucket: "files", keys: ["a"] },
    headers: { "sec-fetch-site": "same-site" },
  });
  assert.equal(res2.status, 403);
  assert.equal(up.calls.length, 0);
});

test("a cross-site read is refused", async () => {
  const up = fakeUpstream(() => new Response(""));
  const res = await call(up, "/api/download?bucket=files&key=a", { headers: { "sec-fetch-site": "cross-site" } });
  assert.equal(res.status, 403);
  assert.equal(up.calls.length, 0);
});

test("JSON routes require a JSON content type (no form posts)", async () => {
  const up = fakeUpstream(() => Response.json({}));
  const res = await call(up, "/api/delete", {
    method: "POST",
    body: "bucket=files",
    headers: { "content-type": "application/x-www-form-urlencoded" },
  });
  assert.equal(res.status, 400);
  assert.equal(up.calls.length, 0);
});

test("pages get a strict CSP and no wildcard CORS", async () => {
  const res = await call(fakeUpstream(() => new Response()), "/");
  assert.equal(res.status, 200);
  const csp = res.headers.get("content-security-policy");
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval|\*/);
  assert.equal(res.headers.get("access-control-allow-origin"), null);
});

test("analytics instruments authenticated HTML, including a conditional navigation", async () => {
  const token = "1".repeat(32);
  const html = await readFile(new URL("../public/index.html", import.meta.url), "utf8");
  const ASSETS = {
    async fetch(request) {
      if (request.headers.has("if-none-match")) return new Response(null, { status: 304 });
      return new Response(html, {
        headers: { "content-type": "text/html; charset=utf-8", etag: '"old"', "content-length": String(html.length) },
      });
    },
  };
  const up = fakeUpstream(() => new Response());
  const settings = { ASSETS, VELMORA_WEB_ANALYTICS_TOKEN: token };

  const page = await call(up, "/", { headers: { "if-none-match": '"old"' } }, settings);
  assert.equal(page.status, 200);
  assert.equal(page.headers.get("etag"), null);
  assert.equal(page.headers.get("content-length"), null);
  assert.equal(page.headers.get("referrer-policy"), "no-referrer");
  const csp = page.headers.get("content-security-policy");
  assert.match(csp, /script-src 'self' https:\/\/static\.cloudflareinsights\.com\/beacon\.min\.js;/);
  assert.match(csp, /connect-src 'self' https:\/\/cloudflareinsights\.com\/cdn-cgi\/rum;/);
  const body = await page.text();
  assert.equal(body.match(/data-cf-beacon=/g)?.length, 1);
  assert.ok(body.includes(`data-cf-beacon='{"token":"${token}","spa":false}'`));
  assert.ok(body.includes('href="https://kofra.app/legal/privacy"'));

  const denied = await call(up, "/", { headers: { "cf-access-jwt-assertion": "invalid" } }, settings);
  assert.equal(denied.status, 403);
  assert.doesNotMatch(denied.headers.get("content-security-policy"), /cloudflareinsights/);
  assert.doesNotMatch(await denied.text(), /data-cf-beacon/);
  const session = await call(up, "/api/session", {}, settings);
  assert.doesNotMatch(session.headers.get("content-security-policy"), /cloudflareinsights/);
  const invalid = await call(up, "/", {}, { ...settings, VELMORA_WEB_ANALYTICS_TOKEN: `${token}"` });
  assert.equal(await invalid.text(), html);
  assert.doesNotMatch(invalid.headers.get("content-security-policy"), /cloudflareinsights/);
});

test("only the release check is told which version answered", async () => {
  const smokeId = "0123456789abcdef.access";
  const up = fakeUpstream(() => new Response("<ListAllMyBucketsResult></ListAllMyBucketsResult>"));
  const down = fakeUpstream(() => new Response("", { status: 500 }));
  const settings = { SMOKE_ACCESS_CLIENT_ID: smokeId, CF_VERSION_METADATA: { id: "this-version" } };
  const smoke = { "cf-access-jwt-assertion": await issuer.token({ type: "app", common_name: smokeId, email: undefined }) };
  const version = async (upstream, path, headers, extra = settings) => {
    const res = await call(upstream, path, { headers }, extra);
    return [res.status, res.headers.get("x-console-version")];
  };
  for (const path of ["/", "/app.js", "/api/session", "/api/buckets"]) {
    assert.deepEqual(await version(up, path, smoke), [200, "this-version"], path);
    assert.deepEqual(await version(up, path, {}), [200, null], `${path} for a person`);
  }
  assert.deepEqual(await version(down, "/api/buckets", smoke), [502, "this-version"]);
  assert.deepEqual(await version(up, "/api/list?bucket=files", smoke), [403, null]);
  assert.deepEqual(await version(up, "/", smoke, { SMOKE_ACCESS_CLIENT_ID: smokeId }), [200, null]);
});

test("a query value with ( ) ! * is sent encoded exactly as it was signed", async () => {
  const up = fakeUpstream(() => new Response(emptyListing));
  await call(up, "/api/list?bucket=files&prefix=" + encodeURIComponent("Photos (2019)!*/"));
  const raw = up.calls[0].url.search;
  assert.match(raw, /prefix=Photos%20%282019%29%21%2A%2F/);
  const pairs = raw.slice(1).split("&").map((p) => p.split("="));
  const { canonicalQuery, uriEncode } = await import("../src/sigv4.js");
  const decoded = pairs.map(([k, v]) => [decodeURIComponent(k), decodeURIComponent(v)]);
  assert.deepEqual(
    pairs.map(([k, v]) => `${k}=${v}`).sort(),
    canonicalQuery(decoded).split("&").sort(),
  );
  assert.equal(uriEncode("(x)"), "%28x%29");
});

test("keys with . or .. segments never reach velmora", async () => {
  const up = fakeUpstream(() => Response.json({}));
  for (const key of ["../../keys", "a/../b", "./a", "a/.", ".."]) {
    const res = await call(up, "/api/info?bucket=files&key=" + encodeURIComponent(key));
    assert.equal(res.status, 400, key);
  }
  assert.equal(up.calls.length, 0);
});

test("a malformed (lone surrogate) key is a 400, not a 500", async () => {
  const up = fakeUpstream(() => Response.json({}));
  const res = await call(up, "/api/move", { method: "POST", body: { bucket: "files", from: "a", to: "b\ud800" } });
  assert.equal(res.status, 400);
});

test("moving a file onto a folder path is refused", async () => {
  const up = fakeUpstream(() => new Response(""));
  const res = await call(up, "/api/move", { method: "POST", body: { bucket: "files", from: "report.pdf", to: "archive/" } });
  assert.equal(res.status, 400);
  assert.equal(up.calls.length, 0);
});

test("the page itself may be reached cross-site (Access login redirect)", async () => {
  const res = await call(fakeUpstream(() => new Response()), "/", { headers: { "sec-fetch-site": "cross-site" } });
  assert.equal(res.status, 200);
});

test("small uploads never overwrite unless asked", async () => {
  let exists = true;
  const up = fakeUpstream((c) =>
    exists && c.headers["if-none-match"] === "*"
      ? new Response("<Error><Code>PreconditionFailed</Code></Error>", { status: 412 })
      : new Response("", { headers: { etag: '"n"' } }),
  );
  const body = new Uint8Array(3);
  const res = await call(up, "/api/object?bucket=files&key=a.txt&type=text/plain", { method: "PUT", body });
  assert.equal(res.status, 409);
  assert.equal(up.calls[0].headers["if-none-match"], "*");
  await assertSigned(up.calls[0], "UNSIGNED-PAYLOAD");
  const res2 = await call(up, "/api/object?bucket=files&key=a.txt&type=text/plain&overwrite=1", { method: "PUT", body });
  assert.equal(res2.status, 200);
  assert.equal(up.calls[1].headers["if-none-match"], undefined);
  exists = false;
});

test("complete is conditional unless overwrite is set", async () => {
  const up = fakeUpstream((c) =>
    c.headers["if-none-match"] === "*"
      ? new Response("<Error><Code>PreconditionFailed</Code></Error>", { status: 412 })
      : new Response("<CompleteMultipartUploadResult><ETag>&quot;m-1&quot;</ETag></CompleteMultipartUploadResult>"),
  );
  const parts = [{ partNumber: 1, etag: '"a1"' }];
  const res = await call(up, "/api/mpu/complete", { method: "POST", body: { bucket: "files", key: "k", uploadId: "u", parts } });
  assert.equal(res.status, 409);
  const res2 = await call(up, "/api/mpu/complete", { method: "POST", body: { bucket: "files", key: "k", uploadId: "u", parts, overwrite: true } });
  assert.equal(res2.status, 200);
  await assertSigned(up.calls[1], await sha256Hex(up.calls[1].body));
});

test("HEAD of a download is a HeadObject, never a GET of the bytes", async () => {
  const up = fakeUpstream(() => new Response(null, { headers: { "content-length": "42", etag: '"e"' } }));
  const res = await call(up, "/api/download?bucket=files&key=k", { method: "HEAD" });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-length"), "42");
  assert.equal(up.calls[0].method, "HEAD");
});

test("DeleteObjects accepts keys with dot segments (they travel in XML, not a path)", async () => {
  const up = fakeUpstream(() => new Response("<DeleteResult></DeleteResult>"));
  const res = await call(up, "/api/delete", { method: "POST", body: { bucket: "files", keys: ["a/../b", "./c"] } });
  assert.equal(res.status, 200);
  assert.match(new TextDecoder().decode(up.calls[0].body), /<Key>a\/\.\.\/b<\/Key>/);
  assert.equal(up.calls[0].url.pathname, "/files");
});

test("head answers existence without velmora state lookups", async () => {
  const up = fakeUpstream((c) => (c.url.pathname.endsWith("/there") ? new Response(null, { headers: { "content-length": "9" } }) : new Response(null, { status: 404 })));
  assert.deepEqual(await (await call(up, "/api/head?bucket=files&key=there")).json(), { exists: true, size: 9, etag: null });
  assert.deepEqual(await (await call(up, "/api/head?bucket=files&key=missing")).json(), { exists: false });
  assert.ok(up.calls.every((c) => c.method === "HEAD" && !c.url.pathname.startsWith("/_admin")));
});

test("move with no source ETag moves nothing", async () => {
  const up = fakeUpstream((c) => (c.method === "HEAD" ? new Response(null, { headers: { "content-length": "1" } }) : new Response("")));
  const res = await call(up, "/api/move", { method: "POST", body: { bucket: "files", from: "a", to: "b" } });
  assert.equal(res.status, 502);
  assert.equal(up.calls.length, 1);
});

test("a source deleted by someone else after the copy counts as moved", async () => {
  const up = moveUpstream({ deleteStatus: 404 });
  const res = await call(up, "/api/move", { method: "POST", body: { bucket: "files", from: "a", to: "b" } });
  assert.equal(res.status, 200);
});

test("a list prefix with dot segments is allowed (it travels in the query)", async () => {
  const up = fakeUpstream(() => new Response(emptyListing));
  const res = await call(up, "/api/list?bucket=files&prefix=" + encodeURIComponent("a/./"));
  assert.equal(res.status, 200);
  assert.equal(up.calls[0].url.searchParams.get("prefix"), "a/./");
  assert.equal(up.calls[0].url.pathname, "/files");
});

test("adopt is off by default: 403 and no call to velmora", async () => {
  const up = fakeUpstream(() => Response.json({ ok: true }));
  const res = await call(up, "/api/buckets", { method: "POST", body: { name: "photos", adopt: true } });
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, "AdoptDisabled");
  assert.equal(up.calls.length, 0);
});

test("ADOPT_BUCKETS allows exact names only", () => {
  assert.equal(adoptAllowed({ ADOPT_BUCKETS: "photos, music" }, "music"), true);
  assert.equal(adoptAllowed({ ADOPT_BUCKETS: "photos" }, "photo"), false);
  assert.equal(adoptAllowed({ ADOPT_BUCKETS: "photos" }, "photos2"), false);
  assert.equal(adoptAllowed({}, "photos"), false);
  assert.equal(adoptAllowed({ ALLOW_ADOPT: "true" }, "photos"), false);
  assert.equal(adoptAllowed({ ALLOW_ADOPT: "1" }, "photos"), true);
});

test("a create answered BucketAlreadyExists makes no grant call", async () => {
  const up = fakeUpstream(() => Response.json({ error: "BucketAlreadyExists", message: "taken" }, { status: 409 }));
  const res = await call(up, "/api/buckets", { method: "POST", body: { name: "photos" } });
  assert.equal(res.status, 409);
  assert.equal((await res.json()).error, "BucketAlreadyExists");
  assert.equal(up.calls.length, 1);
  assert.equal(up.calls[0].url.pathname, "/_admin/buckets");
});

test("a non-boolean adopt takes the create path", async () => {
  for (const adopt of ["true", 1, "yes", null]) {
    const up = fakeUpstream(() => Response.json({ ok: true }));
    const res = await call(up, "/api/buckets", { method: "POST", body: { name: "photos", adopt } }, { ALLOW_ADOPT: "1" });
    assert.equal(res.status, 200);
    assert.equal(up.calls[0].url.pathname, "/_admin/buckets", String(adopt));
  }
});

test("adopting an allowed existing bucket only grants, never creates", async () => {
  const up = fakeUpstream(() => Response.json({ ok: true }));
  const res = await call(up, "/api/buckets", { method: "POST", body: { name: "photos", adopt: true } }, { ADOPT_BUCKETS: "photos" });
  assert.equal(res.status, 200);
  assert.equal(up.calls.length, 1);
  assert.equal(up.calls[0].url.pathname, "/_admin/keys/AKVLTESTTESTTESTTEST/grants");
});

test("the adopt gate is strict about its configuration", () => {
  for (const v of [" 1", "1 ", 1, true, "yes", "", "true", undefined]) {
    assert.equal(adoptAllowed({ ALLOW_ADOPT: v }, "photos"), false, `ALLOW_ADOPT ${JSON.stringify(v)}`);
  }
  for (const v of ["", ",", "*", "PHOTOS", " ,  ", "photos2", "photo"]) {
    assert.equal(adoptAllowed({ ADOPT_BUCKETS: v }, "photos"), false, `ADOPT_BUCKETS ${JSON.stringify(v)}`);
  }
  assert.equal(adoptAllowed({ ADOPT_BUCKETS: " photos " }, "photos"), true);
});

test("adopt of a bucket not on ADOPT_BUCKETS is 403 with no upstream call", async () => {
  const up = fakeUpstream(() => Response.json({ ok: true }));
  const res = await call(up, "/api/buckets", { method: "POST", body: { name: "photos", adopt: true } }, { ADOPT_BUCKETS: "music" });
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, "AdoptDisabled");
  assert.equal(up.calls.length, 0);
});

test("the session says whether adopt is enabled at all", async () => {
  const up = fakeUpstream(() => new Response());
  assert.equal((await (await call(up, "/api/session")).json()).adopt, false);
  assert.equal((await (await call(up, "/api/session", {}, { ADOPT_BUCKETS: "music" })).json()).adopt, true);
  assert.equal((await (await call(up, "/api/session", {}, { ADOPT_BUCKETS: " , " })).json()).adopt, false);
  assert.equal((await (await call(up, "/api/session", {}, { ALLOW_ADOPT: "1" })).json()).adopt, true);
  assert.equal(adoptEnabled({ ALLOW_ADOPT: "yes" }), false);
  assert.equal(up.calls.length, 0);
});

const SMOKE_ID = "0123456789abcdef.access";

async function smokeCall(up, path, { method = "GET", origin } = {}, extraEnv = {}) {
  const token = await issuer.token({ email: undefined, common_name: SMOKE_ID, type: "app" });
  const headers = { "cf-access-jwt-assertion": token };
  if (origin) headers.origin = origin;
  const req = new Request(ORIGIN + path, { method, headers, body: method === "GET" || method === "HEAD" ? undefined : "{}" });
  return handle(req, env(up, { SMOKE_ACCESS_CLIENT_ID: SMOKE_ID, ...extraEnv }), { fetchCerts: issuer.fetchCerts, now: () => NOW });
}

test("a smoke service token reads the page, assets, session and bucket list", async () => {
  const up = fakeUpstream(() => new Response("<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>"));
  for (const path of ["/", "/app.js", "/api/session", "/api/buckets"]) {
    const res = await smokeCall(up, path);
    assert.equal(res.status, 200, path);
  }
  assert.equal((await (await smokeCall(up, "/api/session")).json()).email, undefined);
});

test("a smoke service token cannot reach any other API route or write", async () => {
  const up = fakeUpstream(() => new Response("{}"));
  for (const path of ["/api/list?bucket=files", "/api/download?bucket=files&key=a", "/api/head?bucket=files&key=a", "/api", "/api/", "/api/unknown", "/api/admin"]) {
    assert.equal((await smokeCall(up, path)).status, 403, path);
  }
  for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
    for (const path of ["/api/buckets", "/api/session", "/api/keys", "/"]) {
      const res = await smokeCall(up, path, { method, origin: ORIGIN });
      assert.equal(res.status, 403, `${method} ${path}`);
    }
  }
  assert.equal(up.calls.length, 0);
});

test("a smoke service token is refused when the deploy configures no client id", async () => {
  const up = fakeUpstream(() => new Response("{}"));
  const res = await smokeCall(up, "/api/session", {}, { SMOKE_ACCESS_CLIENT_ID: undefined });
  assert.equal(res.status, 403);
});

test("a human session is not confined to the smoke routes", async () => {
  const up = fakeUpstream(() => new Response(emptyListing));
  const res = await call(up, "/api/list?bucket=files", {}, { SMOKE_ACCESS_CLIENT_ID: SMOKE_ID });
  assert.notEqual(res.status, 403);
});

test("a smoke service token cannot slip past the route check with odd paths or methods", async () => {
  const up = fakeUpstream(() => new Response("{}"));
  for (const path of ["//api/list?bucket=files", "/api//list", "/api/%6cist?bucket=files", "/api/%62uckets", "/api/session/x", "/api/buckets/x", "/apix", "/API/buckets"]) {
    const res = await smokeCall(up, path);
    assert.ok(res.status === 403 || res.status === 200, path);
    assert.equal(up.calls.length, 0, path);
  }
  assert.equal((await smokeCall(up, "/api/download?bucket=files&key=a", { method: "HEAD" })).status, 403);
  assert.equal((await smokeCall(up, "/api/buckets", { method: "OPTIONS" })).status, 403);
  assert.equal(up.calls.length, 0);
});
