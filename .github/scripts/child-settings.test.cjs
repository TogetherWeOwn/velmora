const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");

const root = join(__dirname, "../..");
const start = /\bsubprocess\.(?:run|Popen|call|check_call|check_output)\(/g;
// All of os.environ. One variable is `os.environ[name]`, `os.environ.get(name)` or `if name in os.environ`.
const whole = /(?<!\bif \w+ in )\bos\.environ\b(?!\[|\.get\()/g;

// Spaces for strings and comments. The length stays, and so do the line numbers.
const blank = (text) =>
  text.replace(/("""|''')[\s\S]*?\1|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|#.*/g, (found) => found.replace(/[^\n]/g, " "));

function call(text, from) {
  let end = text.indexOf("(", from) + 1;
  for (let depth = 1; depth > 0 && end < text.length; end++) depth += { "(": 1, ")": -1 }[text[end]] ?? 0;
  return text.slice(from, end);
}

// A child process that can get every variable of the job, secrets included.
function inherited(path, text) {
  const code = blank(text);
  const starts = [...code.matchAll(start)].filter(({ index }) => !/\benv\s*=/.test(call(code, index)));
  return [...starts, ...text.matchAll(whole)].map(({ index }) => {
    const line = text.slice(0, index).split("\n").length;
    return `${path}:${line}: ${text.split("\n")[line - 1].trim()}`;
  });
}

test("the lines that #470 and #502 fixed are refused", () => {
  for (const past of [
    'subprocess.run([*COLLECTOR_COMMAND, "verify", COLLECTOR], check=True, timeout=120)\nother(env=1)',
    'env={**os.environ, "WRANGLER_SEND_METRICS": "false"},',
    'clean_env = {key: value for key, value in os.environ.items()\n             if key not in ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN")}',
  ]) assert.equal(inherited("a.py", past).length, 1, past);
});

test("only an env argument counts, not text in quotes or a comment", () => {
  assert.deepEqual(inherited("a.py", '# )\nsubprocess.run(["wrangler", "deploy", "--env="])  # env=x'), [
    'a.py:2: subprocess.run(["wrangler", "deploy", "--env="])  # env=x',
  ]);
  assert.deepEqual(inherited("a.py", "subprocess.run(['tool', ')'],  # :)\n  env = settings)"), []);
});

test("the tools name each variable that a child process gets", () => {
  const paths = execFileSync("git", ["ls-files", "--", "apps/*.py", "workers/*.py"], { cwd: root, encoding: "utf8" });
  // The tools in ops/ are not checked yet: #551 adds one there that this check would refuse.
  const sources = paths.split("\n").filter((path) => path && !/(^|\/)(tests?|ops)\/|(^|\/)test_/.test(path));
  assert.ok(sources.length > 10, `only ${sources.length} sources`);
  const found = sources.flatMap((path) => inherited(path, readFileSync(join(root, path), "utf8")));
  assert.deepEqual(found, [], "name each variable the child needs, like child_environment() in apps/console/tools/deploy.py: os.environ holds every secret of the job");
});
