const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("node:child_process");
const {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} = require("node:fs");
const { tmpdir } = require("node:os");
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

function runLint(cwd, args = []) {
  return spawnSync("bash", ["scripts/lint-python.sh", ...args], {
    cwd,
    encoding: "utf8",
  });
}

function git(cwd, args) {
  return execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
}

function gitCommit(cwd, message) {
  return spawnSync("git", ["commit", "-m", message], {
    cwd,
    encoding: "utf8",
  });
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
    "#!/usr/bin/env bash\nset -euo pipefail\nexec bash scripts/lint-python.sh --staged\n",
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
      ["dict check then unchecked lookup", UNSAFE_DICT_CHECK_LOOKUP, /reportUnknownVariableType/],
      ["loop with list+dict check then lookup", UNSAFE_LOOP_DICT_CHECK, /reportUnknown/],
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
    assert.match(badCommit.stdout + badCommit.stderr, /reportUnknown/);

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
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
