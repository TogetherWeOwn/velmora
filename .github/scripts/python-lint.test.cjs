const assert = require("node:assert/strict");
const { execFileSync, spawn, spawnSync } = require("node:child_process");
const {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} = require("node:fs");
const { homedir, tmpdir } = require("node:os");
const { join, resolve } = require("node:path");
const { test } = require("node:test");

const ROOT = resolve(__dirname, "../..");
const SCRIPT = join(ROOT, "scripts", "lint-python.sh");
const RUFF_TOML = join(ROOT, "ruff.toml");
const JSON_BOUNDARY = join(ROOT, ".github", "scripts", "json_boundary.py");

const SYNTHETIC_ROOT_PYRIGHT = JSON.stringify(
  {
    pythonVersion: "3.11",
    pythonPlatform: "Linux",
    typeCheckingMode: "basic",
    extraPaths: [".github/scripts"],
    exclude: ["workers/telemetry"],
    reportAny: "error",
    reportUnknownVariableType: "error",
    reportUnknownArgumentType: "error",
    reportUnknownMemberType: "error",
    reportUnnecessaryComparison: "error",
    reportUnreachable: "error",
    executionEnvironments: [
      {
        root: ".github/scripts/json_boundary.py",
        reportAny: "none",
        reportUnknownVariableType: "none",
        reportUnknownArgumentType: "none",
        reportUnknownMemberType: "none",
      },
    ],
  },
  null,
  2,
);

const SYNTHETIC_GH_PYRIGHT = JSON.stringify(
  {
    pythonVersion: "3.11",
    pythonPlatform: "Linux",
    typeCheckingMode: "basic",
    extraPaths: ["."],
    reportAny: "error",
    reportUnknownVariableType: "error",
    reportUnknownArgumentType: "error",
    reportUnknownMemberType: "error",
    reportUnnecessaryComparison: "error",
    reportUnreachable: "error",
    executionEnvironments: [
      {
        root: "json_boundary.py",
        reportAny: "none",
        reportUnknownVariableType: "none",
        reportUnknownArgumentType: "none",
        reportUnknownMemberType: "none",
      },
    ],
  },
  null,
  2,
);

const SYNTHETIC_TELEMETRY_PYRIGHT = JSON.stringify(
  {
    pythonVersion: "3.11",
    pythonPlatform: "Linux",
    typeCheckingMode: "basic",
    extraPaths: [".", "../../.github/scripts"],
    reportAny: "error",
    reportUnknownVariableType: "error",
    reportUnknownArgumentType: "error",
    reportUnknownMemberType: "error",
    reportUnnecessaryComparison: "error",
    reportUnreachable: "error",
    executionEnvironments: [
      {
        root: "../../.github/scripts/json_boundary.py",
        reportAny: "none",
        reportUnknownVariableType: "none",
        reportUnknownArgumentType: "none",
        reportUnknownMemberType: "none",
      },
    ],
  },
  null,
  2,
);

function fixtureGitEnv(overrides = null) {
  const env = { ...process.env };
  delete env.GIT_INDEX_FILE;
  delete env.GIT_DIR;
  delete env.GIT_WORK_TREE;
  delete env.GIT_COMMON_DIR;
  if (overrides) {
    Object.assign(env, overrides);
  }
  return env;
}

function runLint(cwd, args = [], env = null) {
  return spawnSync("bash", ["scripts/lint-python.sh", ...args], {
    cwd,
    env: env || fixtureGitEnv(),
    encoding: "utf8",
  });
}

function git(cwd, args, env = null) {
  return execFileSync("git", args, {
    cwd,
    env: env || fixtureGitEnv(),
    encoding: "utf8",
  }).trim();
}

function gitCommit(cwd, message, env = null, extraArgs = []) {
  return spawnSync("git", ["commit", "-m", message, ...extraArgs], {
    cwd,
    env: env || fixtureGitEnv(),
    encoding: "utf8",
  });
}

function spawnCollect(command, args, { cwd, env = null, detached = true }) {
  const child = spawn(command, args, {
    cwd,
    env: env || fixtureGitEnv(),
    detached,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  let closed = false;
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    stdout += chunk;
  });
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const done = new Promise((resolveDone, rejectDone) => {
    child.on("error", (err) => {
      closed = true;
      rejectDone(err);
    });
    child.on("close", (code, signal) => {
      closed = true;
      resolveDone({ status: code, signal, stdout, stderr });
    });
  });
  return { child, done, detached, isClosed: () => closed };
}

async function terminateChildren(procs, releaseFiles = []) {
  for (const file of releaseFiles) {
    try {
      writeFileSync(file, "go\n", "utf8");
    } catch {}
  }
  for (const proc of procs) {
    if (!proc || proc.isClosed()) continue;
    try {
      if (proc.detached && proc.child.pid) {
        process.kill(-proc.child.pid, "SIGTERM");
      } else {
        proc.child.kill("SIGTERM");
      }
    } catch {}
  }
  const deadline = Date.now() + 3000;
  await Promise.all(
    procs.filter(Boolean).map((proc) =>
      Promise.race([
        proc.done.catch(() => null),
        new Promise((r) => setTimeout(r, Math.max(0, deadline - Date.now()))),
      ]),
    ),
  );
  for (const proc of procs) {
    if (!proc || proc.isClosed()) continue;
    try {
      if (proc.detached && proc.child.pid) {
        process.kill(-proc.child.pid, "SIGKILL");
      } else {
        proc.child.kill("SIGKILL");
      }
    } catch {}
  }
  await Promise.all(
    procs.filter(Boolean).map((proc) =>
      Promise.race([
        proc.done.catch(() => null),
        new Promise((r) => setTimeout(r, 1500)),
      ]),
    ),
  );
}

async function waitForFile(filePath, timeoutMs = 15000, proc = null) {
  let earlyExit = null;
  if (proc) {
    proc.done.then((res) => {
      earlyExit = res;
    });
  }
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (existsSync(filePath)) {
      return;
    }
    if (earlyExit) {
      throw new Error(
        `Process exited (status=${earlyExit.status}, signal=${earlyExit.signal}) before creating ${filePath}:\n${earlyExit.stdout}\n${earlyExit.stderr}`,
      );
    }
    await new Promise((r) => setTimeout(r, 15));
  }
  throw new Error(`Timed out waiting for sync file: ${filePath}`);
}

function makeSyncGitWrapper(binDir) {
  const realGit = execFileSync("which", ["git"], { encoding: "utf8" }).trim();
  const wrapper = join(binDir, "git");
  writeFileSync(
    wrapper,
    `#!/usr/bin/env bash
set -euo pipefail
real_git="${realGit}"

has_arg() {
  local needle="$1"
  shift
  local arg
  for arg in "$@"; do
    if [[ "$arg" == "$needle" ]]; then
      return 0
    fi
  done
  return 1
}

if [[ "\${1:-}" == "write-tree" ]]; then
  if [[ -n "\${TEST_WRITE_TREE_LOG:-}" ]]; then
    printf '%s\\n' "\${GIT_INDEX_FILE:-<unset>}" >> "$TEST_WRITE_TREE_LOG"
  fi
  if [[ "\${TEST_SYNC_PHASE:-}" == "before_write_tree" ]]; then
    if [[ -n "\${TEST_ARRIVED_FILE:-}" ]]; then
      : > "$TEST_ARRIVED_FILE"
    fi
    if [[ -n "\${TEST_RELEASE_FILE:-}" ]]; then
      while [[ ! -f "$TEST_RELEASE_FILE" ]]; do
        sleep 0.01
      done
    fi
  fi
fi

"$real_git" "$@"
rc=$?

if [[ "\${TEST_SYNC_PHASE:-}" == "after_read_tree" ]] && has_arg "read-tree" "$@"; then
  if [[ -n "\${TEST_ARRIVED_FILE:-}" ]]; then
    : > "$TEST_ARRIVED_FILE"
  fi
  if [[ -n "\${TEST_RELEASE_FILE:-}" ]]; then
    while [[ ! -f "$TEST_RELEASE_FILE" ]]; do
      sleep 0.01
    done
  fi
fi

exit "$rc"
`,
    "utf8",
  );
  chmodSync(wrapper, 0o755);
  return wrapper;
}

function assertCleanScratchAndGitDir(scratchTmpDir, gitDirs) {
  const leftoverScratch = readdirSync(scratchTmpDir).filter((name) =>
    name.startsWith("python-lint-staged"),
  );
  assert.deepEqual(
    leftoverScratch,
    [],
    `expected no leftover scratch dirs in ${scratchTmpDir}, found: ${leftoverScratch.join(", ")}`,
  );
  for (const gitDir of gitDirs) {
    const badEntries = readdirSync(gitDir).filter(
      (name) => name.includes("python-lint") || name.endsWith(".lock"),
    );
    assert.deepEqual(
      badEntries,
      [],
      `expected no python-lint artifacts or stale locks in ${gitDir}, found: ${badEntries.join(", ")}`,
    );
  }
}

function createGoodAndBadIndexes(repoDir, outDir) {
  const baseIndex = join(repoDir, ".git", "index");
  const badIndex = join(outDir, "bad.index");
  const goodIndex = join(outDir, "good.index");
  copyFileSync(baseIndex, badIndex);
  copyFileSync(baseIndex, goodIndex);

  const probePath = join(repoDir, ".github", "scripts", "probe.py");
  const orig = readFileSync(probePath, "utf8");
  writeFileSync(probePath, UNSAFE_DICT_CHECK_LOOKUP, "utf8");
  git(repoDir, ["add", ".github/scripts/probe.py"], fixtureGitEnv({ GIT_INDEX_FILE: badIndex }));

  writeFileSync(probePath, `${VALID_PROBE}\n# good staged change\n`, "utf8");
  git(repoDir, ["add", ".github/scripts/probe.py"], fixtureGitEnv({ GIT_INDEX_FILE: goodIndex }));

  writeFileSync(probePath, orig, "utf8");
  return { badIndex, goodIndex };
}

function defaultLintCacheRoot() {
  if (process.env.PYTHON_LINT_CACHE) {
    return process.env.PYTHON_LINT_CACHE;
  }
  const base = process.env.RUNNER_TEMP || process.env.XDG_CACHE_HOME || join(homedir(), ".cache");
  return join(base, "python-lint");
}

function seedColdStdlibCache(coldCacheDir) {
  const srcCache = defaultLintCacheRoot();
  mkdirSync(coldCacheDir, { recursive: true });
  for (const entry of ["ruff-0.17.8", "basedpyright-1.40.3"]) {
    const src = join(srcCache, entry);
    if (existsSync(src)) {
      symlinkSync(src, join(coldCacheDir, entry));
    }
  }
}

function makeSyntheticRepo(files) {
  const dir = mkdtempSync(join(tmpdir(), "velmora-py-lint-test-"));
  git(dir, ["init", "-q", "-b", "main"]);
  git(dir, ["config", "user.email", "test@example.com"]);
  git(dir, ["config", "user.name", "Test"]);
  git(dir, ["config", "commit.gpgsign", "false"]);
  mkdirSync(join(dir, "scripts"), { recursive: true });
  mkdirSync(join(dir, ".github", "scripts"), { recursive: true });
  mkdirSync(join(dir, "workers", "telemetry"), { recursive: true });
  mkdirSync(join(dir, ".githooks"), { recursive: true });
  copyFileSync(SCRIPT, join(dir, "scripts", "lint-python.sh"));
  copyFileSync(RUFF_TOML, join(dir, "ruff.toml"));
  writeFileSync(join(dir, "pyrightconfig.json"), `${SYNTHETIC_ROOT_PYRIGHT}\n`, "utf8");
  writeFileSync(
    join(dir, ".github", "scripts", "pyrightconfig.json"),
    `${SYNTHETIC_GH_PYRIGHT}\n`,
    "utf8",
  );
  writeFileSync(
    join(dir, "workers", "telemetry", "pyrightconfig.json"),
    `${SYNTHETIC_TELEMETRY_PYRIGHT}\n`,
    "utf8",
  );
  copyFileSync(JSON_BOUNDARY, join(dir, ".github", "scripts", "json_boundary.py"));
  const hook = join(dir, ".githooks", "pre-commit");
  writeFileSync(
    hook,
    '#!/usr/bin/env bash\nset -euo pipefail\nif [[ -n "${TEST_PREPEND_PATH:-}" ]]; then\n  export PATH="${TEST_PREPEND_PATH}:$PATH"\nfi\nexec bash scripts/lint-python.sh --staged\n',
    "utf8",
  );
  chmodSync(hook, 0o755);
  git(dir, ["config", "core.hooksPath", ".githooks"]);
  for (const [relPath, content] of Object.entries(files)) {
    const absPath = join(dir, relPath);
    mkdirSync(resolve(absPath, ".."), { recursive: true });
    writeFileSync(absPath, content, "utf8");
  }
  git(dir, ["add", "."]);
  const initCommit = gitCommit(dir, "init");
  assert.equal(initCommit.status, 0, `${initCommit.stdout}\n${initCommit.stderr}`);
  return dir;
}

const VALID_PROBE = `from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from json_boundary import (
    decode_json,
    expect_list,
    expect_object,
    require_bool,
    require_nullable_int,
    require_str,
)


@dataclass(frozen=True)
class LiveSequence:
    table: str
    readable: bool
    last_value: int | None


def parse_live_sequences(raw: str) -> list[LiveSequence]:
    rows: list[LiveSequence] = []
    for item in expect_list(decode_json(raw), label="sequences"):
        row = expect_object(item, label="sequence row")
        rows.append(
            LiveSequence(
                table=require_str(row, "table", label="sequence row", non_empty=True),
                readable=require_bool(row, "readable", label="sequence row"),
                last_value=require_nullable_int(row, "last_value", label="sequence row"),
            )
        )
    return rows


def active_values(rows: Sequence[LiveSequence]) -> list[int]:
    return [row.last_value for row in rows if row.last_value is not None]


def validated_dict_lookup(data: dict[str, int] | None, key: str) -> int:
    if isinstance(data, dict) and key in data and isinstance(data[key], int):
        return data[key]
    return 0
`;

const UNSAFE_ISINSTANCE_BEFORE_KEY_LOOP = `from json_boundary import decode_json, expect_list


def last_values(raw: str) -> list[int]:
    out: list[int] = []
    for row in expect_list(decode_json(raw)):
        if not isinstance(row, dict) or not isinstance(row["last_value"], int):
            raise ValueError("bad row")
        out.append(row["last_value"])
    return out
`;

const UNSAFE_NULLABLE_LOOP_DICT = `from json_boundary import decode_json, expect_list


def last_values(raw: str) -> list[int | None]:
    out: list[int | None] = []
    for row in expect_list(decode_json(raw)):
        if not isinstance(row, dict) or (row["last_value"] is not None and not isinstance(row["last_value"], int)):
            raise ValueError("bad row")
        out.append(row["last_value"])
    return out
`;

const UNSAFE_IS_NONE_DICT = `from json_boundary import decode_json, expect_list


def has_null(raw: str) -> bool:
    for row in expect_list(decode_json(raw)):
        if isinstance(row, dict) and row["last_value"] is None:
            return True
    return False
`;

const UNSAFE_FSTRING_DICT = `from json_boundary import decode_json, expect_list


def labels(raw: str) -> list[str]:
    out: list[str] = []
    for row in expect_list(decode_json(raw)):
        if isinstance(row, dict):
            out.append(f"{row['last_value']}")
    return out
`;

const UNSAFE_SINGLE_OBJECT_DICT = `from json_boundary import decode_json


def read_one(raw: str) -> int:
    row = decode_json(raw)
    if not isinstance(row, dict) or not isinstance(row["last_value"], int):
        raise ValueError("bad row")
    return row["last_value"]
`;

const UNSAFE_SINGLE_OBJECT_FSTRING = `from json_boundary import decode_json


def format_one(raw: str) -> str:
    row = decode_json(raw)
    if isinstance(row, dict):
        return f"{row['account_id']}"
    return ""
`;

const UNSAFE_TYPE_IS_DICT = `from json_boundary import decode_json, expect_list


def last_values(raw: str) -> list[int]:
    out: list[int] = []
    for row in expect_list(decode_json(raw)):
        if type(row) is not dict or not isinstance(row["last_value"], int):
            raise ValueError("bad row")
        out.append(row["last_value"])
    return out
`;

const UNSAFE_MATCH_DICT = `from json_boundary import decode_json, expect_list


def last_values(raw: str) -> list[int]:
    out: list[int] = []
    for row in expect_list(decode_json(raw)):
        match row:
            case dict():
                if isinstance(row["last_value"], int):
                    out.append(row["last_value"])
    return out
`;

const UNSAFE_JSON_LOADS = `import json


def read_last_value(raw: str) -> object:
    return json.loads(raw)["last_value"]
`;

const UNSAFE_JSON_LOAD = `import json
from typing import IO


def read_result_id(response: IO[str]) -> object:
    return json.load(response)["result"]["id"]
`;

const UNSAFE_LOOP_DECODED_LIST = `from json_boundary import decode_json, expect_list


def read_values(raw: str) -> list[object]:
    out: list[object] = []
    for row in expect_list(decode_json(raw), label="rows"):
        out.append(row["last_value"])
    return out
`;

const UNSAFE_LOOP_EXPECT_OBJECT = `from json_boundary import decode_json, expect_list, expect_object


def read_values(raw: str) -> list[object]:
    out: list[object] = []
    for item in expect_list(decode_json(raw), label="rows"):
        row = expect_object(item, label="row")
        out.append(row["last_value"])
    return out
`;

const UNSAFE_DICT_CHECK_LOOKUP = `from json_boundary import decode_json


def read_value(raw: str) -> object:
    row = decode_json(raw)
    if isinstance(row, dict):
        return row["last_value"]
    return None
`;

const UNSAFE_LOOP_DICT_CHECK = `from json_boundary import decode_json


def read_values(raw: str) -> list[object]:
    rows = decode_json(raw)
    if not isinstance(rows, list):
        raise ValueError("expected list")
    out: list[object] = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("expected dict")
        if row.get("last_value") is None:
            continue
        out.append(row["last_value"])
    return out
`;

const UNSAFE_PY311_FSTRING = `def format_ver(crate: str, parts: tuple[int, int, int]) -> str:
    return f'{crate} {'.'.join(map(str, parts))}'
`;

const UNSAFE_PLW1508 = `import os


def read_port() -> int:
    return int(os.environ.get("PORT", 5432))
`;

const UNSAFE_PLW1510 = `import subprocess


def unsafe_gate() -> bool:
    out = subprocess.run(["true"], capture_output=True)
    return out.returncode == 0
`;

test("an interrupted cache publisher cannot block the next two lint runs", () => {
  const dir = makeSyntheticRepo({ ".github/scripts/probe.py": VALID_PROBE });
  const cache = mkdtempSync(join(tmpdir(), "velmora-abandoned-cache-"));
  try {
    seedColdStdlibCache(cache);
    mkdirSync(join(cache, ".stdlib-venv-3.11-bp.lock"));
    for (let attempt = 0; attempt < 2; attempt++) {
      const result = runLint(dir, [], fixtureGitEnv({ PYTHON_LINT_CACHE: cache }));
      assert.equal(result.status, 0, result.stdout + result.stderr);
      assert.ok(existsSync(join(cache, "stdlib-venv-3.11-bp", "bin", "python")));
      assert.deepEqual(readdirSync(cache).filter((entry) => entry.includes("-tmp.")), []);
    }
  } finally {
    rmSync(cache, { recursive: true, force: true });
    rmSync(dir, { recursive: true, force: true });
  }
});

test("repository passes pinned ruff and basedpyright checks", () => {
  const res = runLint(ROOT);
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
});

test("github scripts python boundary unit tests pass", () => {
  const res = spawnSync(
    "python3",
    [
      "-I",
      "-B",
      "-m",
      "unittest",
      "discover",
      "-s",
      join(ROOT, ".github", "scripts"),
      "-p",
      "test_*.py",
    ],
    { cwd: ROOT, encoding: "utf8" },
  );
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
});

test("json_boundary distinguishes missing last_value from valid null at runtime", () => {
  const script = `
import sys
sys.path.insert(0, ${JSON.stringify(join(ROOT, ".github", "scripts"))})
from json_boundary import decode_json, expect_object, require_nullable_int

ok_null = expect_object(decode_json('{"table":"t","last_value":null}'), label="sequence row")
assert require_nullable_int(ok_null, "last_value", label="sequence row") is None
ok_int = expect_object(decode_json('{"table":"t","last_value":42}'), label="sequence row")
assert require_nullable_int(ok_int, "last_value", label="sequence row") == 42

missing = expect_object(decode_json('{"table":"t"}'), label="sequence row")
try:
    require_nullable_int(missing, "last_value", label="sequence row")
except ValueError as err:
    assert "missing required field 'last_value'" in str(err), str(err)
else:
    raise AssertionError("expected ValueError on missing last_value")
`;
  const res = spawnSync("python3", ["-I", "-B", "-c", script], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
});

test("staged and full checks type Python under .agents", () => {
  const dir = makeSyntheticRepo({});
  try {
    mkdirSync(join(dir, ".agents", "skills"), { recursive: true });
    const config = ".agents/pyrightconfig.json";
    copyFileSync(join(ROOT, config), join(dir, config));
    git(dir, ["add", config]);
    const setup = gitCommit(dir, "add agent config");
    assert.equal(setup.status, 0, setup.stdout + setup.stderr);
    const file = ".agents/skills/check.py";
    writeFileSync(join(dir, file), 'count: int = "wrong"\n');
    git(dir, ["add", file]);
    for (const result of [gitCommit(dir, "bad agent type"), runLint(dir)]) {
      assert.notEqual(result.status, 0);
      assert.match(result.stdout + result.stderr, /reportAssignmentType/);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("real git commit and full lint refuse unsafe JSON lookups and ruff bugs while valid controls pass under 3 seconds", () => {
  const dir = makeSyntheticRepo({
    ".github/scripts/probe.py": VALID_PROBE,
    "workers/telemetry/deploy.py": VALID_PROBE,
  });
  try {
    const cases = [
      ["json.loads subscript", UNSAFE_JSON_LOADS, /TID251|reportAny/],
      ["json.load nested subscript", UNSAFE_JSON_LOAD, /TID251|reportAny/],
      ["loop over decoded list subscript", UNSAFE_LOOP_DECODED_LIST, /reportIndexIssue/],
      ["loop over expect_object subscript", UNSAFE_LOOP_EXPECT_OBJECT, /reportIndexIssue/],
      ["dict check then unchecked lookup", UNSAFE_DICT_CHECK_LOOKUP, /reportArgumentType|reportUnknown/],
      ["loop with list+dict check then lookup", UNSAFE_LOOP_DICT_CHECK, /reportArgumentType|reportUnknown/],
      ["isinstance(row, dict) before isinstance(row[k], int)", UNSAFE_ISINSTANCE_BEFORE_KEY_LOOP, /reportArgumentType|reportCallIssue/],
      ["nullable loop dict lookup", UNSAFE_NULLABLE_LOOP_DICT, /reportArgumentType|reportCallIssue/],
      ["dict check with is None lookup", UNSAFE_IS_NONE_DICT, /reportArgumentType|reportCallIssue/],
      ["dict check with f-string lookup", UNSAFE_FSTRING_DICT, /reportArgumentType|reportCallIssue/],
      ["single decoded object dict lookup", UNSAFE_SINGLE_OBJECT_DICT, /reportArgumentType|reportCallIssue/],
      ["single decoded object f-string other field", UNSAFE_SINGLE_OBJECT_FSTRING, /reportArgumentType|reportCallIssue/],
      ["type(row) is not dict bypass", UNSAFE_TYPE_IS_DICT, /reportUnnecessaryComparison/],
      ["match case dict() bypass", UNSAFE_MATCH_DICT, /reportUnnecessaryComparison|reportUnreachable/],
      ["py311 f-string quote reuse", UNSAFE_PY311_FSTRING, /invalid-syntax/],
      ["non-string os.environ.get default", UNSAFE_PLW1508, /PLW1508/],
      ["unchecked subprocess.run", UNSAFE_PLW1510, /PLW1510/],
    ];
    for (const [label, source, pattern] of cases) {
      writeFileSync(join(dir, ".github", "scripts", "probe.py"), source, "utf8");
      git(dir, ["add", ".github/scripts/probe.py"]);
      const commitRes = gitCommit(dir, `bad: ${label}`);
      assert.notEqual(commitRes.status, 0, `expected git commit to refuse: ${label}`);
      assert.match(commitRes.stdout + commitRes.stderr, pattern, label);

      const fullRes = runLint(dir);
      assert.notEqual(fullRes.status, 0, `expected full lint to refuse: ${label}`);
      assert.match(fullRes.stdout + fullRes.stderr, pattern, label);
    }

    // Valid control with mixed index/worktree: staged valid edit commits even if worktree is broken.
    writeFileSync(join(dir, ".github", "scripts", "probe.py"), `${VALID_PROBE}\n`, "utf8");
    git(dir, ["add", ".github/scripts/probe.py"]);
    writeFileSync(join(dir, ".github", "scripts", "probe.py"), UNSAFE_LOOP_DICT_CHECK, "utf8");

    const t0 = performance.now();
    const okCommit = gitCommit(dir, "valid control with broken worktree");
    const elapsedMs = performance.now() - t0;
    assert.equal(okCommit.status, 0, `${okCommit.stdout}\n${okCommit.stderr}`);
    assert.ok(elapsedMs < 3000, `real git commit took ${elapsedMs.toFixed(1)} ms (>= 3000 ms)`);

    // Reverse mixed index/worktree: staged broken edit fails commit even if worktree is clean.
    git(dir, ["add", ".github/scripts/probe.py"]);
    writeFileSync(join(dir, ".github", "scripts", "probe.py"), `${VALID_PROBE}\n`, "utf8");
    const badCommit = gitCommit(dir, "broken staged with clean worktree");
    assert.notEqual(badCommit.status, 0, "staged unsafe lookup must fail git commit even when worktree is clean");
    assert.match(badCommit.stdout + badCommit.stderr, /reportArgumentType|reportUnknown/);

    // Reset probe.py cleanly and verify staged error routing in workers/telemetry/deploy.py.
    git(dir, ["add", ".github/scripts/probe.py"]);
    writeFileSync(join(dir, "workers", "telemetry", "deploy.py"), UNSAFE_LOOP_EXPECT_OBJECT, "utf8");
    git(dir, ["add", "workers/telemetry/deploy.py"]);
    const telemetryCommit = gitCommit(dir, "bad: telemetry unsafe lookup");
    assert.notEqual(telemetryCommit.status, 0, "expected git commit to refuse unsafe lookup in workers/telemetry/deploy.py");
    assert.match(telemetryCommit.stdout + telemetryCommit.stderr, /reportIndexIssue/);

    const telemetryFull = runLint(dir);
    assert.notEqual(telemetryFull.status, 0, "expected full lint to refuse unsafe lookup in workers/telemetry/deploy.py");
    assert.match(telemetryFull.stdout + telemetryFull.stderr, /reportIndexIssue/);

    // Explicit paths mode used by scripts/check-changed.sh normalizes leading ./ paths
    // and routes directory arguments through every applicable pyrightconfig.json scope.
    const explicitBad = runLint(dir, ["--", "./workers/telemetry/deploy.py"]);
    assert.notEqual(explicitBad.status, 0);
    assert.match(explicitBad.stdout + explicitBad.stderr, /reportIndexIssue/);

    const dirBad = runLint(dir, ["--", "workers"]);
    assert.notEqual(dirBad.status, 0, "expected -- workers to route workers/telemetry through its config");
    assert.match(dirBad.stdout + dirBad.stderr, /reportIndexIssue/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("pg-cutover-disarm R0 non-skipped regression distinguishes restored vs changed row", () => {
  const res = spawnSync(
    "python3",
    [
      "-B",
      "workers/s3-bridge/tools/test_pg_copy.py",
      "-k",
      "test_r0_zero_changes_distinguishes_restored_row_from_changed_row_without_wrangler",
    ],
    { cwd: ROOT, env: fixtureGitEnv(), encoding: "utf8" },
  );
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
});

test("overlapping good and bad indexes before lint and at snapshot cannot falsely approve bad commits", async () => {
  const dir = makeSyntheticRepo({ ".github/scripts/probe.py": VALID_PROBE });
  const aux = mkdtempSync(join(tmpdir(), "velmora-py-lint-race-"));
  const testTmp = join(aux, "tmp");
  const binDir = join(aux, "bin");
  mkdirSync(testTmp, { recursive: true });
  mkdirSync(binDir, { recursive: true });
  makeSyncGitWrapper(binDir);
  const gitDir = git(dir, ["rev-parse", "--absolute-git-dir"]);
  const activeProcs = [];
  const releaseFiles = [];

  try {
    const { badIndex, goodIndex } = createGoodAndBadIndexes(dir, aux);
    const wrappedPath = `${binDir}:${process.env.PATH}`;

    // Overlap after read-tree and before ruff and basedpyright.
    const arrived1 = join(aux, "arrived-before-lint");
    const release1 = join(aux, "release-before-lint");
    releaseFiles.push(release1);
    const procA1 = spawnCollect("bash", ["scripts/lint-python.sh", "--staged"], {
      cwd: dir,
      env: fixtureGitEnv({
        TMPDIR: testTmp,
        PATH: wrappedPath,
        GIT_INDEX_FILE: badIndex,
        TEST_SYNC_PHASE: "after_read_tree",
        TEST_ARRIVED_FILE: arrived1,
        TEST_RELEASE_FILE: release1,
      }),
    });
    activeProcs.push(procA1);
    await waitForFile(arrived1, 15000, procA1);

    const resB1 = runLint(dir, ["--staged"], fixtureGitEnv({
      TMPDIR: testTmp,
      GIT_INDEX_FILE: goodIndex,
    }));
    assert.equal(resB1.status, 0, `good index failed while bad overlapped: ${resB1.stdout}\n${resB1.stderr}`);

    writeFileSync(release1, "go\n", "utf8");
    const resA1 = await procA1.done;
    assert.notEqual(resA1.status, 0, "bad index must still fail when good index overlaps before lint");
    assert.match(resA1.stdout + resA1.stderr, /reportArgumentType|reportUnknownVariableType/);
    assertCleanScratchAndGitDir(testTmp, [gitDir]);

    // Overlap at snapshot while holding bad.index.lock.
    const arrived2 = join(aux, "arrived-at-snapshot");
    const release2 = join(aux, "release-at-snapshot");
    releaseFiles.push(release2);
    const writeTreeLog = join(aux, "write-tree.log");
    const badLock = `${badIndex}.lock`;
    const procA2 = spawnCollect("bash", ["scripts/lint-python.sh", "--staged"], {
      cwd: dir,
      env: fixtureGitEnv({
        TMPDIR: testTmp,
        PATH: wrappedPath,
        GIT_INDEX_FILE: badIndex,
        TEST_SYNC_PHASE: "before_write_tree",
        TEST_ARRIVED_FILE: arrived2,
        TEST_RELEASE_FILE: release2,
        TEST_WRITE_TREE_LOG: writeTreeLog,
      }),
    });
    activeProcs.push(procA2);
    await waitForFile(arrived2, 15000, procA2);

    writeFileSync(badLock, "held\n", "utf8");
    let resA2;
    try {
      const resB2 = runLint(dir, ["--staged"], fixtureGitEnv({
        TMPDIR: testTmp,
        PATH: wrappedPath,
        GIT_INDEX_FILE: goodIndex,
        TEST_WRITE_TREE_LOG: writeTreeLog,
      }));
      assert.equal(resB2.status, 0, `good index failed at snapshot overlap: ${resB2.stdout}\n${resB2.stderr}`);

      writeFileSync(release2, "go\n", "utf8");
      resA2 = await procA2.done;
    } finally {
      rmSync(badLock, { force: true });
    }
    assert.notEqual(resA2.status, 0, "bad index must still fail when good index overlaps at snapshot");
    assert.match(resA2.stdout + resA2.stderr, /reportArgumentType|reportUnknownVariableType/);
    assert.doesNotMatch(resA2.stdout + resA2.stderr, /Unable to create.*\.lock/);

    const loggedIndexes = readFileSync(writeTreeLog, "utf8").trim().split("\n");
    assert.equal(loggedIndexes.length, 2);
    assert.notEqual(loggedIndexes[0], loggedIndexes[1]);
    for (const idxPath of loggedIndexes) {
      assert.ok(idxPath.startsWith(testTmp), `expected snapshot index in TMPDIR, got: ${idxPath}`);
      assert.notEqual(idxPath, badIndex);
      assert.notEqual(idxPath, goodIndex);
      assert.ok(!idxPath.includes("python-lint-tree.index"), `must never use fixed python-lint-tree.index: ${idxPath}`);
    }
    assertCleanScratchAndGitDir(testTmp, [gitDir]);
  } finally {
    await terminateChildren(activeProcs, releaseFiles);
    rmSync(dir, { recursive: true, force: true });
    rmSync(aux, { recursive: true, force: true });
  }
});

test("same bad index overlapping twice and concurrent cold cache stdlib venv stay isolated", async () => {
  const dir = makeSyntheticRepo({ ".github/scripts/probe.py": VALID_PROBE });
  const aux = mkdtempSync(join(tmpdir(), "velmora-py-lint-same-bad-"));
  const testTmp = join(aux, "tmp");
  const binDir = join(aux, "bin");
  const coldCache = join(aux, "cold-cache");
  mkdirSync(testTmp, { recursive: true });
  mkdirSync(binDir, { recursive: true });
  makeSyncGitWrapper(binDir);
  seedColdStdlibCache(coldCache);
  const gitDir = git(dir, ["rev-parse", "--absolute-git-dir"]);
  const activeProcs = [];
  const releaseFiles = [];

  try {
    const { badIndex, goodIndex } = createGoodAndBadIndexes(dir, aux);
    const wrappedPath = `${binDir}:${process.env.PATH}`;

    for (const phase of ["before_write_tree", "after_read_tree"]) {
      const arrivedA = join(aux, `arrived-a-${phase}`);
      const arrivedB = join(aux, `arrived-b-${phase}`);
      const release = join(aux, `release-${phase}`);
      releaseFiles.push(release);
      const writeTreeLog = join(aux, `log-${phase}`);

      const procA = spawnCollect("bash", ["scripts/lint-python.sh", "--staged"], {
        cwd: dir,
        env: fixtureGitEnv({
          TMPDIR: testTmp,
          PATH: wrappedPath,
          GIT_INDEX_FILE: badIndex,
          TEST_SYNC_PHASE: phase,
          TEST_ARRIVED_FILE: arrivedA,
          TEST_RELEASE_FILE: release,
          TEST_WRITE_TREE_LOG: writeTreeLog,
        }),
      });
      const procB = spawnCollect("bash", ["scripts/lint-python.sh", "--staged"], {
        cwd: dir,
        env: fixtureGitEnv({
          TMPDIR: testTmp,
          PATH: wrappedPath,
          GIT_INDEX_FILE: badIndex,
          TEST_SYNC_PHASE: phase,
          TEST_ARRIVED_FILE: arrivedB,
          TEST_RELEASE_FILE: release,
          TEST_WRITE_TREE_LOG: writeTreeLog,
        }),
      });
      activeProcs.push(procA, procB);

      await Promise.all([
        waitForFile(arrivedA, 15000, procA),
        waitForFile(arrivedB, 15000, procB),
      ]);
      writeFileSync(release, "go\n", "utf8");
      const [resA, resB] = await Promise.all([procA.done, procB.done]);

      for (const [name, res] of [
        ["A", resA],
        ["B", resB],
      ]) {
        assert.notEqual(res.status, 0, `${phase} proc ${name} must refuse bad index`);
        const combined = res.stdout + res.stderr;
        assert.match(combined, /reportArgumentType|reportUnknownVariableType/);
        assert.doesNotMatch(combined, /Unable to create.*\.lock/);
      }

      const logged = readFileSync(writeTreeLog, "utf8").trim().split("\n");
      assert.equal(logged.length, 2);
      assert.notEqual(logged[0], logged[1]);
      assertCleanScratchAndGitDir(testTmp, [gitDir]);
    }

    // Concurrent cold-cache stdlib venv creation across good and bad indexes.
    const coldArrivedA = join(aux, "cold-a");
    const coldArrivedB = join(aux, "cold-b");
    const coldRelease = join(aux, "cold-release");
    releaseFiles.push(coldRelease);
    const coldBad = spawnCollect("bash", ["scripts/lint-python.sh", "--staged"], {
      cwd: dir,
      env: fixtureGitEnv({
        TMPDIR: testTmp,
        PYTHON_LINT_CACHE: coldCache,
        PATH: wrappedPath,
        GIT_INDEX_FILE: badIndex,
        TEST_SYNC_PHASE: "after_read_tree",
        TEST_ARRIVED_FILE: coldArrivedA,
        TEST_RELEASE_FILE: coldRelease,
      }),
    });
    const coldGood = spawnCollect("bash", ["scripts/lint-python.sh", "--staged"], {
      cwd: dir,
      env: fixtureGitEnv({
        TMPDIR: testTmp,
        PYTHON_LINT_CACHE: coldCache,
        PATH: wrappedPath,
        GIT_INDEX_FILE: goodIndex,
        TEST_SYNC_PHASE: "after_read_tree",
        TEST_ARRIVED_FILE: coldArrivedB,
        TEST_RELEASE_FILE: coldRelease,
      }),
    });
    activeProcs.push(coldBad, coldGood);
    await Promise.all([
      waitForFile(coldArrivedA, 15000, coldBad),
      waitForFile(coldArrivedB, 15000, coldGood),
    ]);
    writeFileSync(coldRelease, "go\n", "utf8");
    const [coldBadRes, coldGoodRes] = await Promise.all([coldBad.done, coldGood.done]);
    assert.equal(coldGoodRes.status, 0, `cold cache good failed: ${coldGoodRes.stdout}\n${coldGoodRes.stderr}`);
    assert.notEqual(coldBadRes.status, 0, "cold cache bad must fail");
    assert.match(coldBadRes.stdout + coldBadRes.stderr, /reportArgumentType|reportUnknownVariableType/);
    assert.ok(existsSync(join(coldCache, "stdlib-venv-3.11-bp", "bin", "python")));
    assert.ok(existsSync(join(coldCache, "stdlib-venv-3.11-bp", "pyvenv.cfg")));
    const coldLocks = readdirSync(coldCache).filter((name) => name.endsWith(".lock"));
    assert.deepEqual(coldLocks, [], `unexpected cache lock leftovers: ${coldLocks.join(", ")}`);
    assertCleanScratchAndGitDir(testTmp, [gitDir]);
  } finally {
    await terminateChildren(activeProcs, releaseFiles);
    rmSync(dir, { recursive: true, force: true });
    rmSync(aux, { recursive: true, force: true });
  }
});

test("preserves alternate GIT_INDEX_FILE, --tree, linked worktrees, staged-only behavior, and SIGTERM cleanup", async () => {
  const dir = makeSyntheticRepo({ ".github/scripts/probe.py": VALID_PROBE });
  const aux = mkdtempSync(join(tmpdir(), "velmora-py-lint-modes-"));
  const testTmp = join(aux, "tmp");
  const binDir = join(aux, "bin");
  const wtDir = join(aux, "linked-wt");
  mkdirSync(testTmp, { recursive: true });
  mkdirSync(binDir, { recursive: true });
  makeSyncGitWrapper(binDir);
  const mainGitDir = git(dir, ["rev-parse", "--absolute-git-dir"]);
  const activeProcs = [];
  const releaseFiles = [];

  try {
    // Relative alternate GIT_INDEX_FILE from repo root and subdirectory.
    const relBad = "alt-bad.index";
    const relGood = "alt-good.index";
    copyFileSync(join(dir, ".git", "index"), join(dir, relBad));
    copyFileSync(join(dir, ".git", "index"), join(dir, relGood));

    writeFileSync(join(dir, ".github", "scripts", "probe.py"), UNSAFE_DICT_CHECK_LOOKUP, "utf8");
    git(dir, ["add", ".github/scripts/probe.py"], fixtureGitEnv({ GIT_INDEX_FILE: relBad }));
    const badTree = git(dir, ["write-tree"], fixtureGitEnv({ GIT_INDEX_FILE: relBad }));

    writeFileSync(join(dir, ".github", "scripts", "probe.py"), `${VALID_PROBE}\n# rel good\n`, "utf8");
    git(dir, ["add", ".github/scripts/probe.py"], fixtureGitEnv({ GIT_INDEX_FILE: relGood }));
    const goodTree = git(dir, ["write-tree"], fixtureGitEnv({ GIT_INDEX_FILE: relGood }));

    writeFileSync(join(dir, ".github", "scripts", "probe.py"), VALID_PROBE, "utf8");

    const relBadRoot = runLint(dir, ["--staged"], fixtureGitEnv({
      TMPDIR: testTmp,
      GIT_INDEX_FILE: relBad,
    }));
    assert.notEqual(relBadRoot.status, 0);
    assert.match(relBadRoot.stdout + relBadRoot.stderr, /reportArgumentType|reportUnknownVariableType/);

    const relBadSub = spawnSync("bash", ["../scripts/lint-python.sh", "--staged"], {
      cwd: join(dir, "scripts"),
      env: fixtureGitEnv({ TMPDIR: testTmp, GIT_INDEX_FILE: relBad }),
      encoding: "utf8",
    });
    assert.notEqual(relBadSub.status, 0);
    assert.match(relBadSub.stdout + relBadSub.stderr, /reportArgumentType|reportUnknownVariableType/);

    const relGoodRoot = runLint(dir, ["--staged"], fixtureGitEnv({
      TMPDIR: testTmp,
      GIT_INDEX_FILE: relGood,
    }));
    assert.equal(relGoodRoot.status, 0, `${relGoodRoot.stdout}\n${relGoodRoot.stderr}`);

    // Tree mode works with --staged or standalone even when .git/index.lock exists.
    const indexLock = join(mainGitDir, "index.lock");
    writeFileSync(indexLock, "locked\n", "utf8");
    try {
      const stagedBadTree = runLint(dir, ["--staged", "--tree", badTree], fixtureGitEnv({
        TMPDIR: testTmp,
      }));
      assert.notEqual(stagedBadTree.status, 0);
      assert.match(stagedBadTree.stdout + stagedBadTree.stderr, /reportArgumentType|reportUnknownVariableType/);

      const bareBadTree = runLint(dir, ["--tree", badTree], fixtureGitEnv({
        TMPDIR: testTmp,
      }));
      assert.notEqual(bareBadTree.status, 0);
      assert.match(bareBadTree.stdout + bareBadTree.stderr, /reportArgumentType|reportUnknownVariableType/);

      const stagedGoodTree = runLint(dir, ["--staged", "--tree", goodTree], fixtureGitEnv({
        TMPDIR: testTmp,
      }));
      assert.equal(stagedGoodTree.status, 0, `${stagedGoodTree.stdout}\n${stagedGoodTree.stderr}`);

      const invalidTree = runLint(
        dir,
        ["--staged", "--tree", "0000000000000000000000000000000000000000"],
        fixtureGitEnv({ TMPDIR: testTmp }),
      );
      assert.notEqual(invalidTree.status, 0);
    } finally {
      rmSync(indexLock, { force: true });
    }
    rmSync(join(dir, relBad), { force: true });
    rmSync(join(dir, relGood), { force: true });

    // Staged-only skips lint when only non-Python file is staged despite broken worktree.
    writeFileSync(join(dir, ".github", "scripts", "probe.py"), UNSAFE_DICT_CHECK_LOOKUP, "utf8");
    writeFileSync(join(dir, "README.md"), "docs change\n", "utf8");
    git(dir, ["add", "README.md"]);
    const nonPyCommit = gitCommit(dir, "docs only commit with broken worktree", fixtureGitEnv({
      TMPDIR: testTmp,
    }));
    assert.equal(nonPyCommit.status, 0, `${nonPyCommit.stdout}\n${nonPyCommit.stderr}`);
    writeFileSync(join(dir, ".github", "scripts", "probe.py"), VALID_PROBE, "utf8");

    // Linked worktree overlapping real commits including git commit --only.
    git(dir, ["worktree", "add", "-q", "-b", "wt-branch", wtDir]);
    const wtGitDir = git(wtDir, ["rev-parse", "--absolute-git-dir"]);

    writeFileSync(join(dir, ".github", "scripts", "probe.py"), UNSAFE_DICT_CHECK_LOOKUP, "utf8");
    git(dir, ["add", ".github/scripts/probe.py"]);

    writeFileSync(join(wtDir, ".github", "scripts", "probe.py"), `${VALID_PROBE}\n# linked wt\n`, "utf8");

    const wtArrived = join(aux, "wt-arrived");
    const wtRelease = join(aux, "wt-release");
    releaseFiles.push(wtRelease);
    const mainBadCommit = spawnCollect("git", ["commit", "-m", "main bad commit"], {
      cwd: dir,
      env: fixtureGitEnv({
        TMPDIR: testTmp,
        TEST_PREPEND_PATH: binDir,
        TEST_SYNC_PHASE: "after_read_tree",
        TEST_ARRIVED_FILE: wtArrived,
        TEST_RELEASE_FILE: wtRelease,
      }),
    });
    activeProcs.push(mainBadCommit);
    await waitForFile(wtArrived, 15000, mainBadCommit);

    const wtOnlyGood = gitCommit(
      wtDir,
      "linked wt path-only valid commit",
      fixtureGitEnv({ TMPDIR: testTmp }),
      ["--only", "--", ".github/scripts/probe.py"],
    );
    assert.equal(wtOnlyGood.status, 0, `${wtOnlyGood.stdout}\n${wtOnlyGood.stderr}`);

    writeFileSync(wtRelease, "go\n", "utf8");
    const mainBadRes = await mainBadCommit.done;
    assert.notEqual(mainBadRes.status, 0);
    assert.match(mainBadRes.stdout + mainBadRes.stderr, /reportArgumentType|reportUnknownVariableType/);

    writeFileSync(join(wtDir, ".github", "scripts", "probe.py"), UNSAFE_DICT_CHECK_LOOKUP, "utf8");
    const wtOnlyBad = gitCommit(
      wtDir,
      "linked wt path-only bad commit",
      fixtureGitEnv({ TMPDIR: testTmp }),
      ["--only", "--", ".github/scripts/probe.py"],
    );
    assert.notEqual(wtOnlyBad.status, 0);
    assert.match(wtOnlyBad.stdout + wtOnlyBad.stderr, /reportArgumentType|reportUnknownVariableType/);

    // SIGTERM cleans up per-invocation scratch directory with no leftovers or stale locks.
    const termArrived = join(aux, "term-arrived");
    const termRelease = join(aux, "term-never-released");
    const termProc = spawnCollect("bash", ["scripts/lint-python.sh", "--staged"], {
      cwd: dir,
      detached: true,
      env: fixtureGitEnv({
        TMPDIR: testTmp,
        PATH: `${binDir}:${process.env.PATH}`,
        TEST_SYNC_PHASE: "after_read_tree",
        TEST_ARRIVED_FILE: termArrived,
        TEST_RELEASE_FILE: termRelease,
      }),
    });
    activeProcs.push(termProc);
    await waitForFile(termArrived, 15000, termProc);
    const activeScratch = readdirSync(testTmp).filter((name) =>
      name.startsWith("python-lint-staged"),
    );
    assert.equal(activeScratch.length, 1);
    process.kill(-termProc.child.pid, "SIGTERM");
    const termRes = await termProc.done;
    assert.notEqual(termRes.status, 0);

    assertCleanScratchAndGitDir(testTmp, [mainGitDir, wtGitDir]);
  } finally {
    await terminateChildren(activeProcs, releaseFiles);
    rmSync(dir, { recursive: true, force: true });
    rmSync(aux, { recursive: true, force: true });
  }
});

test("staged deletions, rename-away, and deleted imported modules trigger full checks without nonexistent paths", () => {
  const dir = makeSyntheticRepo({ "notes.txt": "keep\n" });
  try {
    // Configure baselineFile so apps/baselined.py starts cleanly baselined.
    const rootCfg = JSON.parse(SYNTHETIC_ROOT_PYRIGHT);
    rootCfg.extraPaths = [".github/scripts", "apps"];
    rootCfg.baselineFile = ".basedpyright/baseline.json";
    writeFileSync(join(dir, "pyrightconfig.json"), `${JSON.stringify(rootCfg, null, 2)}\n`, "utf8");
    mkdirSync(join(dir, "apps"), { recursive: true });
    writeFileSync(join(dir, "apps", "helper_mod.py"), "def value() -> int:\n    return 7\n", "utf8");
    writeFileSync(
      join(dir, "apps", "caller_mod.py"),
      "from helper_mod import value\n\n\ndef read() -> int:\n    return value()\n",
      "utf8",
    );
    writeFileSync(join(dir, "apps", "baselined.py"), "def bad() -> int:\n    return 'not_an_int'\n", "utf8");
    const initBase = runLint(dir, ["--update-baseline"]);
    assert.equal(initBase.status, 0, `${initBase.stdout}\n${initBase.stderr}`);
    git(dir, ["add", "."]);
    const setupCommit = gitCommit(dir, "add baselined file and imported helper");
    assert.equal(setupCommit.status, 0, `${setupCommit.stdout}\n${setupCommit.stderr}`);

    for (const path of ["scripts/check-changed.sh", ".github/scripts/check-comment-length.cjs"]) {
      copyFileSync(join(ROOT, path), join(dir, path));
    }
    git(dir, ["mv", "apps/helper_mod.py", "helper.txt"]);
    const renamed = spawnSync("bash", ["scripts/check-changed.sh", "HEAD"], {
      cwd: dir, env: fixtureGitEnv(), encoding: "utf8",
    });
    assert.notEqual(renamed.status, 0, "renaming an imported module to text must fail");
    assert.match(renamed.stdout + renamed.stderr, /reportMissingImports|helper_mod/);
    git(dir, ["mv", "helper.txt", "apps/helper_mod.py"]);

    // 1. Deletion-only .basedpyright/baseline.json commit with working copy intact must fail commit and --tree.
    git(dir, ["rm", "--cached", ".basedpyright/baseline.json"]);
    assert.ok(existsSync(join(dir, ".basedpyright", "baseline.json")), "working copy baseline must stay intact");
    const delBaseTree = git(dir, ["write-tree"]);
    const delBaseCommit = gitCommit(dir, "delete baseline only");
    assert.notEqual(delBaseCommit.status, 0, "deletion-only baseline commit must fail");
    assert.match(delBaseCommit.stdout + delBaseCommit.stderr, /reportReturnType/);

    const delBaseTreeRes = runLint(dir, ["--staged", "--tree", delBaseTree]);
    assert.notEqual(delBaseTreeRes.status, 0, "--staged --tree must fail on deletion-only baseline tree");
    assert.match(delBaseTreeRes.stdout + delBaseTreeRes.stderr, /reportReturnType/);

    const bareDelBaseTreeRes = runLint(dir, ["--tree", delBaseTree]);
    assert.notEqual(bareDelBaseTreeRes.status, 0, "--tree must fail on deletion-only baseline tree");

    // Full lint fails when baseline is removed from working copy too.
    const savedBaseline = readFileSync(join(dir, ".basedpyright", "baseline.json"), "utf8");
    rmSync(join(dir, ".basedpyright", "baseline.json"));
    const delBaseFull = runLint(dir);
    assert.notEqual(delBaseFull.status, 0, "full lint must fail when baseline is removed");
    assert.match(delBaseFull.stdout + delBaseFull.stderr, /reportReturnType/);
    writeFileSync(join(dir, ".basedpyright", "baseline.json"), savedBaseline, "utf8");
    git(dir, ["reset", "--", ".basedpyright/baseline.json"]);

    // 2. Deletion-only imported .py module (working copy intact) fails without passing nonexistent path.
    git(dir, ["rm", "--cached", "apps/helper_mod.py"]);
    assert.ok(existsSync(join(dir, "apps", "helper_mod.py")));
    const delPyTree = git(dir, ["write-tree"]);
    const delPyCommit = gitCommit(dir, "delete imported helper module");
    assert.notEqual(delPyCommit.status, 0, "deleting an imported .py module must fail commit");
    const delPyOut = delPyCommit.stdout + delPyCommit.stderr;
    assert.match(delPyOut, /reportMissingImports|helper_mod/);
    assert.doesNotMatch(delPyOut, /No such file or directory/i);

    const delPyTreeRes = runLint(dir, ["--tree", delPyTree]);
    assert.notEqual(delPyTreeRes.status, 0, "--tree must fail on deleted imported module");
    git(dir, ["reset", "--", "apps/helper_mod.py"]);

    // 3. Rename-away of imported .py module fails without passing nonexistent old path.
    git(dir, ["mv", "apps/helper_mod.py", "apps/helper_moved.py"]);
    const mvCommit = gitCommit(dir, "rename away imported helper module");
    assert.notEqual(mvCommit.status, 0, "rename-away of imported module must fail commit");
    const mvOut = mvCommit.stdout + mvCommit.stderr;
    assert.match(mvOut, /reportMissingImports|helper_mod/);
    assert.doesNotMatch(mvOut, /No such file or directory/i);
    git(dir, ["mv", "apps/helper_moved.py", "apps/helper_mod.py"]);

    // 4. Deletion-only non-Python file still commits cleanly.
    git(dir, ["rm", "--cached", "notes.txt"]);
    const delDocCommit = gitCommit(dir, "delete non-python file only");
    assert.equal(delDocCommit.status, 0, `${delDocCommit.stdout}\n${delDocCommit.stderr}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("forced assertion failure during overlap terminates paused child promptly and leaves no waiting processes", async () => {
  const dir = makeSyntheticRepo({ ".github/scripts/probe.py": VALID_PROBE });
  const aux = mkdtempSync(join(tmpdir(), "velmora-py-lint-forced-fail-"));
  const testTmp = join(aux, "tmp");
  const binDir = join(aux, "bin");
  mkdirSync(testTmp, { recursive: true });
  mkdirSync(binDir, { recursive: true });
  makeSyncGitWrapper(binDir);
  const gitDir = git(dir, ["rev-parse", "--absolute-git-dir"]);

  const activeProcs = [];
  const releaseFiles = [];
  let pausedProc = null;
  let caught = null;
  let cleanupMs = 0;

  try {
    const { badIndex } = createGoodAndBadIndexes(dir, aux);
    const arrived = join(aux, "forced-arrived");
    const release = join(aux, "forced-release");
    releaseFiles.push(release);
    pausedProc = spawnCollect("bash", ["scripts/lint-python.sh", "--staged"], {
      cwd: dir,
      detached: true,
      env: fixtureGitEnv({
        TMPDIR: testTmp,
        PATH: `${binDir}:${process.env.PATH}`,
        GIT_INDEX_FILE: badIndex,
        TEST_SYNC_PHASE: "after_read_tree",
        TEST_ARRIVED_FILE: arrived,
        TEST_RELEASE_FILE: release,
      }),
    });
    activeProcs.push(pausedProc);
    await waitForFile(arrived, 15000, pausedProc);

    // Force an assertion throw before release is ever written.
    assert.fail("forced good-index assertion failure before release");
  } catch (err) {
    caught = err;
  } finally {
    const t0 = performance.now();
    await terminateChildren(activeProcs, releaseFiles);
    cleanupMs = performance.now() - t0;
    assertCleanScratchAndGitDir(testTmp, [gitDir]);
    rmSync(dir, { recursive: true, force: true });
    rmSync(aux, { recursive: true, force: true });
  }

  assert.ok(caught && /forced good-index assertion failure/.test(String(caught.message)));
  assert.ok(pausedProc && pausedProc.isClosed(), "paused child must be closed after forced failure cleanup");
  assert.ok(cleanupMs < 3000, `forced failure cleanup took ${cleanupMs.toFixed(1)} ms (>= 3000 ms)`);
  assert.throws(() => process.kill(pausedProc.child.pid, 0), /ESRCH/);
  assert.throws(() => process.kill(-pausedProc.child.pid, 0), /ESRCH/);
});

test("fixture helpers strip an inherited GIT_INDEX_FILE so external staged state is never mutated", () => {
  const probe = mkdtempSync(join(tmpdir(), "velmora-ext-index-"));
  const prevIndex = process.env.GIT_INDEX_FILE;
  let synthDir = null;
  try {
    git(probe, ["init", "-q", "-b", "main"]);
    writeFileSync(join(probe, "keep.txt"), "external\n", "utf8");
    git(probe, ["add", "keep.txt"]);
    const extIndex = join(probe, ".git", "index");
    const before = readFileSync(extIndex);

    process.env.GIT_INDEX_FILE = extIndex;
    synthDir = makeSyntheticRepo({ ".github/scripts/probe.py": VALID_PROBE });
    const after = readFileSync(extIndex);
    assert.deepEqual(after, before, "inherited GIT_INDEX_FILE must not be modified by fixture repo setup");
  } finally {
    if (prevIndex === undefined) {
      delete process.env.GIT_INDEX_FILE;
    } else {
      process.env.GIT_INDEX_FILE = prevIndex;
    }
    if (synthDir) rmSync(synthDir, { recursive: true, force: true });
    rmSync(probe, { recursive: true, force: true });
  }
});

test("check-changed.sh handles café.py, newline filenames, collection failures, and jq Rust dispatch", () => {
  const dir = makeSyntheticRepo({ ".github/scripts/probe.py": VALID_PROBE });
  const aux = mkdtempSync(join(tmpdir(), "velmora-check-changed-"));
  const binDir = join(aux, "bin");
  const cargoLog = join(aux, "cargo.log");
  mkdirSync(binDir, { recursive: true });

  try {
    copyFileSync(join(ROOT, "scripts", "check-changed.sh"), join(dir, "scripts", "check-changed.sh"));
    chmodSync(join(dir, "scripts", "check-changed.sh"), 0o755);
    copyFileSync(
      join(ROOT, ".github", "scripts", "check-comment-length.cjs"),
      join(dir, ".github", "scripts", "check-comment-length.cjs"),
    );
    mkdirSync(join(dir, "crates", "demo", "src"), { recursive: true });
    writeFileSync(join(dir, "crates", "demo", "src", "lib.rs"), "pub fn ok() -> i32 { 1 }\n", "utf8");
    git(dir, ["add", "."]);
    const initRes = gitCommit(dir, "add check-changed and dummy rust crate");
    assert.equal(initRes.status, 0, `${initRes.stdout}\n${initRes.stderr}`);

    const cargoStub = join(binDir, "cargo");
    writeFileSync(
      cargoStub,
      `#!/usr/bin/env bash
set -euo pipefail
if [[ "\${1:-}" == "metadata" ]]; then
  printf '{"packages":[{"name":"demo","manifest_path":"%s/crates/demo/Cargo.toml"}]}\\n' "$PWD"
  exit 0
fi
printf '%s\\n' "$*" >> "${cargoLog}"
exit 0
`,
      "utf8",
    );
    chmodSync(cargoStub, 0o755);

    const runCheckChanged = (args = ["HEAD"]) =>
      spawnSync("bash", ["scripts/check-changed.sh", ...args], {
        cwd: dir,
        env: fixtureGitEnv({ PATH: `${binDir}:${process.env.PATH}` }),
        encoding: "utf8",
      });

    // 1. Untracked broken café.py must be dispatched and refused.
    const cafePath = join(dir, "café.py");
    writeFileSync(cafePath, UNSAFE_DICT_CHECK_LOOKUP, "utf8");
    const untrackedCafeBad = runCheckChanged(["HEAD"]);
    assert.notEqual(untrackedCafeBad.status, 0, "untracked broken café.py must fail check-changed.sh");
    assert.match(untrackedCafeBad.stdout + untrackedCafeBad.stderr, /reportArgumentType|reportUnknownVariableType/);

    // 2. Untracked valid café.py passes and preserves no-Rust-package jq path.
    writeFileSync(cafePath, VALID_PROBE, "utf8");
    const untrackedCafeOk = runCheckChanged(["HEAD"]);
    assert.equal(untrackedCafeOk.status, 0, `${untrackedCafeOk.stdout}\n${untrackedCafeOk.stderr}`);
    assert.match(untrackedCafeOk.stdout, /check-changed: no Rust package changed/);

    // 3. Tracked modified broken café.py must be dispatched and refused.
    git(dir, ["add", "café.py"]);
    const addCafe = gitCommit(dir, "track valid café.py");
    assert.equal(addCafe.status, 0, `${addCafe.stdout}\n${addCafe.stderr}`);
    writeFileSync(cafePath, UNSAFE_DICT_CHECK_LOOKUP, "utf8");
    const trackedCafeBad = runCheckChanged(["HEAD"]);
    assert.notEqual(trackedCafeBad.status, 0, "tracked broken café.py must fail check-changed.sh");
    assert.match(trackedCafeBad.stdout + trackedCafeBad.stderr, /reportArgumentType|reportUnknownVariableType/);
    writeFileSync(cafePath, VALID_PROBE, "utf8");

    // 4. Untracked and tracked broken filenames containing a literal newline must fail.
    mkdirSync(join(dir, "sub"), { recursive: true });
    const nlRel = "sub/line1\nline2.py";
    const nlPath = join(dir, nlRel);
    writeFileSync(nlPath, UNSAFE_DICT_CHECK_LOOKUP, "utf8");
    const untrackedNlBad = runCheckChanged(["HEAD"]);
    assert.notEqual(untrackedNlBad.status, 0, "untracked newline filename must fail check-changed.sh");
    assert.match(untrackedNlBad.stdout + untrackedNlBad.stderr, /reportArgumentType|reportUnknownVariableType/);

    const dirNlBad = runLint(dir, ["--", "sub"]);
    assert.notEqual(dirNlBad.status, 0, "directory expansion must fail on newline filename");
    assert.match(dirNlBad.stdout + dirNlBad.stderr, /reportArgumentType|reportUnknownVariableType/);

    writeFileSync(nlPath, VALID_PROBE, "utf8");
    const untrackedNlOk = runCheckChanged(["HEAD"]);
    assert.equal(untrackedNlOk.status, 0, `${untrackedNlOk.stdout}\n${untrackedNlOk.stderr}`);

    git(dir, ["add", nlRel]);
    const addNl = gitCommit(dir, "track valid newline filename");
    assert.equal(addNl.status, 0, `${addNl.stdout}\n${addNl.stderr}`);
    writeFileSync(nlPath, UNSAFE_DICT_CHECK_LOOKUP, "utf8");
    const trackedNlBad = runCheckChanged(["HEAD"]);
    assert.notEqual(trackedNlBad.status, 0, "tracked broken newline filename must fail check-changed.sh");
    assert.match(trackedNlBad.stdout + trackedNlBad.stderr, /reportArgumentType|reportUnknownVariableType/);
    writeFileSync(nlPath, VALID_PROBE, "utf8");

    // 5. Deleted tracked café.py triggers full lint without passing nonexistent path.
    rmSync(cafePath);
    const delCafeRes = runCheckChanged(["HEAD"]);
    assert.equal(delCafeRes.status, 0, `${delCafeRes.stdout}\n${delCafeRes.stderr}`);
    assert.doesNotMatch(delCafeRes.stdout + delCafeRes.stderr, /No such file or directory/i);
    git(dir, ["checkout", "--", "café.py"]);

    // 6. Collection failure on invalid base ref must fail non-zero.
    const badBase = runCheckChanged(["nonexistent-base-ref-xyz"]);
    assert.notEqual(badBase.status, 0, "invalid base ref must fail check-changed.sh");

    // 7. jq Rust package selection still dispatches changed Rust packages alongside café.py.
    writeFileSync(cafePath, `${VALID_PROBE}\n# comment\n`, "utf8");
    writeFileSync(join(dir, "crates", "demo", "src", "lib.rs"), "pub fn ok() -> i32 { 2 }\n", "utf8");
    const rustAndPy = runCheckChanged(["HEAD"]);
    assert.equal(rustAndPy.status, 0, `${rustAndPy.stdout}\n${rustAndPy.stderr}`);
    const cargoCalls = readFileSync(cargoLog, "utf8").trim().split("\n");
    assert.ok(cargoCalls.some((line) => line.startsWith("fmt --all --check")), cargoCalls.join("\n"));
    assert.ok(cargoCalls.some((line) => line.includes("clippy --locked -p demo")), cargoCalls.join("\n"));
    assert.ok(cargoCalls.some((line) => line.includes("test --locked -p demo")), cargoCalls.join("\n"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(aux, { recursive: true, force: true });
  }
});

test("root .gitignore ignores .wrangler cache files", () => {
  const res = spawnSync("git", ["check-ignore", "-q", ".wrangler/cache/cf.json"], {
    cwd: ROOT,
    env: fixtureGitEnv(),
    encoding: "utf8",
  });
  assert.equal(res.status, 0, ".wrangler/cache/cf.json must be ignored by root .gitignore");
});
