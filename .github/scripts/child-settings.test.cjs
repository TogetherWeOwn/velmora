const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { existsSync, readdirSync, readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");

const root = join(__dirname, "../..");
const PYTHON = execFileSync("python3", ["-I", "-B", "-c", "import sys; print(sys.executable)"], {
  encoding: "utf8",
  env: { PATH: process.env.PATH ?? "" },
}).trim();

const ALLOWLIST_HINT = "child_environment() in apps/console/tools/deploy.py";

const AST_CHECKER = String.raw`
import ast
import json
import sys

OS_MODULES = {"os", "posix", "nt"}
ENV_ATTRS = {"environ", "environb"}
IMPLICIT_MODULES = {"subprocess", *OS_MODULES}
WILDCARD_BLOCKED_MODULES = {"subprocess", "asyncio", "asyncio.subprocess", "pty", *OS_MODULES}
ALLOWLIST_HINT = ${JSON.stringify(ALLOWLIST_HINT)}

ENV_LAUNCHERS = {
    ("subprocess", "run"): (None, False),
    ("subprocess", "Popen"): (10, False),
    ("subprocess", "call"): (None, False),
    ("subprocess", "check_call"): (None, False),
    ("subprocess", "check_output"): (None, False),
    ("asyncio", "create_subprocess_exec"): (None, False),
    ("asyncio", "create_subprocess_shell"): (None, False),
    ("asyncio.subprocess", "create_subprocess_exec"): (None, False),
    ("asyncio.subprocess", "create_subprocess_shell"): (None, False),
    **{(m, n): (2, False) for m in OS_MODULES for n in ("execve", "execvpe", "posix_spawn", "posix_spawnp")},
    **{(m, n): (3, False) for m in OS_MODULES for n in ("spawnve", "spawnvpe")},
    **{(m, n): (-1, True) for m in OS_MODULES for n in ("execle", "execlpe", "spawnle", "spawnlpe")},
}

ALWAYS_INHERIT_LAUNCHERS = {
    ("subprocess", "getoutput"),
    ("subprocess", "getstatusoutput"),
    ("pty", "spawn"),
    *{
        (m, n)
        for m in OS_MODULES
        for n in ("system", "popen", "execl", "execlp", "execv", "execvp", "spawnl", "spawnlp", "spawnv", "spawnvp")
    },
}


def positional_env(args, index, variadic_last):
    if index is None:
        return None
    expanded = []
    for arg in args:
        if isinstance(arg, ast.Starred) and isinstance(arg.value, (ast.List, ast.Tuple)):
            expanded.extend(arg.value.elts)
        else:
            expanded.append(arg)
    if variadic_last:
        return expanded[-1] if len(expanded) >= 2 and not isinstance(expanded[-1], ast.Starred) else None
    if len(expanded) <= index or any(isinstance(arg, ast.Starred) for arg in expanded[:index + 1]):
        return None
    return expanded[index]


def nullable(binding):
    return binding and binding[0] in ("none", "maybe_none")


def non_null(binding):
    if binding == ("none",):
        return ("other",)
    return binding[1] if nullable(binding) else binding


def is_const_none(node):
    return isinstance(node, ast.Constant) and node.value is None


def resolve_member(mod, attr):
    if (mod, attr) == ("asyncio", "subprocess"):
        return ("module", "asyncio.subprocess")
    return ("symbol", mod, attr)


def narrow_none_test(test):
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], (ast.Is, ast.IsNot)):
        left, right = test.left, test.comparators[0]
        target = left.id if isinstance(left, ast.Name) and is_const_none(right) else (
            right.id if isinstance(right, ast.Name) and is_const_none(left) else None
        )
        if target is not None:
            return (({target}, set()), (set(), {target})) if isinstance(test.ops[0], ast.Is) else ((set(), {target}), ({target}, set()))
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Name):
        return (set(), set()), (set(), {test.operand.id})
    if isinstance(test, ast.Name):
        return (set(), {test.id}), (set(), set())
    return (set(), set()), (set(), set())


def terminates(stmts):
    return bool(stmts) and isinstance(stmts[-1], (ast.Return, ast.Raise, ast.Break, ast.Continue))


def identities(binding):
    value = non_null(binding)
    if not value or value[0] == "other":
        return ()
    return value[1] if value[0] == "choices" else (value,)


def combine(values):
    # A canonical order keeps the loop fixed point independent of branch order.
    choices = tuple(sorted(set(values)))
    if not choices:
        return ("other",)
    return choices[0] if len(choices) == 1 else ("choices", choices)


def member_of(binding, attr):
    return combine(resolve_member(v[1], attr) for v in identities(binding) if v[0] == "module")


def merge_scopes(left, right):
    merged = {}
    for key in set(left) | set(right):
        a, b = left.get(key), right.get(key)
        if a == b and a is not None:
            merged[key] = a
        else:
            identity = combine(identities(a) + identities(b))
            merged[key] = ("maybe_none", identity) if nullable(a) or nullable(b) else identity
    return merged


class Analyzer(ast.NodeVisitor):
    def __init__(self, path, text, tree):
        self.path = path
        self.lines = text.splitlines()
        self.parents = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
        self.scopes = [(False, {})]
        self.findings = []
        self.loops = []

    def add(self, code, lineno, reason):
        snippet = self.lines[lineno - 1].strip() if 1 <= lineno <= len(self.lines) else ""
        message = f"{self.path}:{lineno}: {reason}: {snippet}" if snippet else f"{self.path}:{lineno}: {reason}"
        finding = {"path": self.path, "line": lineno, "code": code, "message": message}
        if finding not in self.findings:
            self.findings.append(finding)

    def current_scope(self):
        return self.scopes[-1][1]

    def lookup(self, name):
        for idx in range(len(self.scopes) - 1, -1, -1):
            is_class, scope = self.scopes[idx]
            if is_class and idx != len(self.scopes) - 1:
                continue
            if name in scope:
                return scope[name]
        return ("module", name) if name in IMPLICIT_MODULES else None

    def resolve(self, expr):
        if isinstance(expr, (ast.IfExp, ast.BoolOp)):
            values = expr.values if isinstance(expr, ast.BoolOp) else (expr.body, expr.orelse)
            choices = combine(item for value in values for item in identities(self.resolve(value)))
            return ("maybe_none", choices) if self.is_nullable_env(expr) else choices
        if isinstance(expr, ast.Name):
            return self.lookup(expr.id)
        if isinstance(expr, ast.Attribute):
            # Keep the literal checks from main independently of inference.
            # A wrapper may return the real module on an unresolved path.
            owner = self.resolve(expr.value)
            name = getattr(expr.value, "id", None) or getattr(expr.value, "attr", None)
            if name in IMPLICIT_MODULES:
                owner = combine(identities(owner) + (("module", name),))
            return member_of(owner, expr.attr)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id == "getattr"
            and self.lookup("getattr") is None
            and len(expr.args) >= 2
            and isinstance(expr.args[1], ast.Constant)
            and isinstance(expr.args[1].value, str)
        ):
            return member_of(self.resolve(expr.args[0]), expr.args[1].value)
        return None

    def is_nullable_env(self, expr, non_null_names=frozenset()):
        if is_const_none(expr):
            return True
        if isinstance(expr, ast.Name):
            return expr.id not in non_null_names and nullable(self.lookup(expr.id))
        if isinstance(expr, ast.IfExp):
            (_, then_non_null), (_, else_non_null) = narrow_none_test(expr.test)
            return self.is_nullable_env(expr.body, non_null_names | then_non_null) or self.is_nullable_env(
                expr.orelse, non_null_names | else_non_null
            )
        if isinstance(expr, ast.BoolOp):
            return self.is_nullable_env(expr.values[-1], non_null_names) if isinstance(expr.op, ast.Or) else any(
                self.is_nullable_env(v, non_null_names) for v in expr.values
            )
        if isinstance(expr, ast.NamedExpr):
            return self.is_nullable_env(expr.value, non_null_names)
        return False

    def binding_for_expr(self, expr):
        resolved = self.resolve(expr)
        if resolved and resolved[0] in ("module", "symbol", "choices", "maybe_none"):
            return resolved
        if is_const_none(expr):
            return ("none",)
        return ("maybe_none", ("other",)) if self.is_nullable_env(expr) else ("other",)

    def bind_import(self, node, record_wildcard):
        scope = self.current_scope()
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                scope[name] = ("module", alias.name if alias.asname else name)
            return
        if node.level != 0 or not node.module:
            for alias in node.names:
                if alias.name != "*":
                    scope[alias.asname or alias.name] = ("other",)
            return
        for alias in node.names:
            if alias.name == "*":
                if record_wildcard and node.module in WILDCARD_BLOCKED_MODULES:
                    self.add(
                        "wildcard-import",
                        node.lineno,
                        f"wildcard import from {node.module} hides process launches or os.environ access; import the module or explicit names instead",
                    )
            else:
                scope[alias.asname or alias.name] = resolve_member(node.module, alias.name)

    def assignment_value(self, expr):
        if isinstance(expr, (ast.Tuple, ast.List)):
            return [self.assignment_value(item) for item in expr.elts]
        return self.binding_for_expr(expr)

    def bind_target(self, target, binding):
        if isinstance(target, ast.Name):
            self.current_scope()[target.id] = ("other",) if isinstance(binding, list) else binding
        elif isinstance(target, (ast.Tuple, ast.List)):
            matching = isinstance(binding, list) and len(binding) == len(target.elts)
            for idx, elt in enumerate(target.elts):
                self.bind_target(elt, binding[idx] if matching else ("other",))
        elif isinstance(target, ast.Starred):
            self.bind_target(target.value, ("other",))
        else:
            self.visit(target)

    def is_safe_environ_node(self, node):
        parent = self.parents.get(node)
        return (
            (isinstance(parent, ast.Subscript) and parent.value is node and not isinstance(parent.slice, ast.Slice))
            or (isinstance(parent, ast.Attribute) and parent.value is node and parent.attr == "get")
            or (
                isinstance(parent, ast.Compare)
                and parent.left is not node
                and len(parent.ops) == 1
                and isinstance(parent.ops[0], (ast.In, ast.NotIn))
                and parent.comparators[0] is node
            )
        )

    def check_environ_ref(self, node, resolved):
        for identity in identities(resolved):
            if identity[0] != "symbol" or identity[1] not in OS_MODULES or identity[2] not in ENV_ATTRS:
                continue
            if not self.is_safe_environ_node(node):
                target = f"{identity[1]}.{identity[2]}"
                self.add(
                    "whole-environ",
                    node.lineno,
                    f"reads or copies all of {target}; name each variable with os.environ[key] or os.environ.get(key), like {ALLOWLIST_HINT}",
                )
            return True
        return False

    def narrow_scope(self, base, none_names, non_null_names):
        scoped = dict(base)
        for name in none_names:
            if self.lookup(name) in (None, ("other",)) or nullable(self.lookup(name)):
                scoped[name] = ("none",)
        for name in non_null_names:
            if nullable(self.lookup(name)):
                scoped[name] = non_null(self.lookup(name))
        return scoped

    def visit_Module(self, node):
        for stmt in node.body:
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                self.bind_import(stmt, record_wildcard=False)
        for stmt in node.body:
            self.visit(stmt)

    def visit_Import(self, node):
        self.bind_import(node, record_wildcard=True)

    visit_ImportFrom = visit_Import

    def visit_Assign(self, node):
        self.visit(node.value)
        binding = self.assignment_value(node.value)
        for target in node.targets:
            self.bind_target(target, binding)

    def visit_AnnAssign(self, node):
        self.visit(node.annotation)
        if node.value is not None:
            self.visit(node.value)
            self.bind_target(node.target, self.assignment_value(node.value))
        elif not isinstance(node.target, ast.Name):
            self.visit(node.target)

    def visit_AugAssign(self, node):
        self.visit(node.target)
        self.visit(node.value)
        if isinstance(node.target, ast.Name):
            self.current_scope()[node.target.id] = ("other",)

    def visit_NamedExpr(self, node):
        self.visit(node.value)
        self.current_scope()[node.target.id] = self.binding_for_expr(node.value)

    def visit_Delete(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.current_scope().pop(target.id, None)
            else:
                self.visit(target)

    def visit_If(self, node):
        self.visit(node.test)
        is_class, before_ref = self.scopes[-1]
        before = dict(before_ref)
        (then_none, then_non_null), (else_none, else_non_null) = narrow_none_test(node.test)

        then_scope = self.narrow_scope(before, then_none, then_non_null)
        else_scope = self.narrow_scope(before, else_none, else_non_null)

        self.scopes[-1] = (is_class, then_scope)
        for stmt in node.body:
            self.visit(stmt)
        then_after = self.scopes[-1][1]

        self.scopes[-1] = (is_class, else_scope)
        for stmt in node.orelse:
            self.visit(stmt)
        else_after = self.scopes[-1][1]

        then_ends, else_ends = terminates(node.body), terminates(node.orelse)
        merged = dict(else_after) if then_ends and not else_ends else (
            dict(then_after) if else_ends and not then_ends else merge_scopes(then_after, else_after)
        )
        self.scopes[-1] = (is_class, merged)

    def visit_Match(self, node):
        self.visit(node.subject)
        is_class, before = self.scopes[-1]
        exits = []
        for case in node.cases:
            self.scopes[-1] = (is_class, dict(before))
            self.visit(case.pattern)
            if case.guard is not None:
                self.visit(case.guard)
            for stmt in case.body:
                self.visit(stmt)
            if not terminates(case.body):
                exits.append(self.current_scope())
            if case.guard is None and isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None:
                break
        else:
            # No unconditional wildcard or capture, so no case may run.
            exits.append(before)
        merged = exits.pop() if exits else before
        for scope in exits:
            merged = merge_scopes(merged, scope)
        self.scopes[-1] = (is_class, merged)

    def visit_Continue(self, node):
        if self.loops:
            self.loops[-1]["continue"].append(dict(self.current_scope()))

    def visit_Break(self, node):
        if self.loops:
            self.loops[-1]["break"].append(dict(self.current_scope()))

    def _visit_loop(self, header, target, body, orelse):
        self.visit(header)
        is_class, before_ref = self.scopes[-1]
        before = dict(before_ref)
        # Revisit the body until another iteration adds no possible bindings.
        while True:
            self.scopes[-1] = (is_class, dict(before))
            if target is not None:
                self.bind_target(target, ("other",))
            self.loops.append({"continue": [], "break": []})
            after = before
            for stmt in body:
                self.visit(stmt)
                if terminates([stmt]):
                    break
            else:
                after = merge_scopes(before, self.current_scope())
            paths = self.loops.pop()
            for scope in paths["continue"]:
                after = merge_scopes(after, scope)
            if after == before:
                break
            before = after
        self.scopes[-1] = (is_class, after)
        for stmt in orelse:
            self.visit(stmt)
        # Only normal exhaustion runs the else suite.
        for scope in paths["break"]:
            self.scopes[-1] = (is_class, merge_scopes(self.current_scope(), scope))

    def visit_For(self, node):
        self._visit_loop(node.iter, node.target, node.body, node.orelse)

    visit_AsyncFor = visit_For

    def visit_While(self, node):
        self._visit_loop(node.test, None, node.body, node.orelse)

    def visit_With(self, node):
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self.bind_target(item.optional_vars, ("other",))
        # A context manager can suppress an exception at any statement.
        is_class, scope = self.scopes[-1]
        exits = dict(scope)
        for stmt in node.body:
            self.visit(stmt)
            exits = merge_scopes(exits, self.current_scope())
        self.scopes[-1] = (is_class, exits)

    visit_AsyncWith = visit_With

    def visit_Try(self, node):
        is_class, scope = self.scopes[-1]
        exceptional = dict(scope)
        for stmt in node.body:
            self.visit(stmt)
            exceptional = merge_scopes(exceptional, self.current_scope())
        for stmt in node.orelse:
            self.visit(stmt)
        exits = self.current_scope()
        for handler in node.handlers:
            self.scopes[-1] = (is_class, dict(exceptional))
            self.visit(handler)
            if not terminates(handler.body):
                exits = merge_scopes(exits, self.current_scope())
        # An unhandled exception also runs finally, then propagates. Check
        # that path separately so its bindings cannot escape past the try.
        if node.finalbody and exceptional != exits:
            self.scopes[-1] = (is_class, exceptional)
            for stmt in node.finalbody:
                self.visit(stmt)
        self.scopes[-1] = (is_class, exits)
        for stmt in node.finalbody:
            self.visit(stmt)

    visit_TryStar = visit_Try

    def visit_ExceptHandler(self, node):
        if node.type is not None:
            self.visit(node.type)
        if node.name:
            self.current_scope()[node.name] = ("other",)
        for stmt in node.body:
            self.visit(stmt)

    def _param_binding(self, name, default):
        # A caller may supply the real module even when a test double is
        # the default. Keep the same literal module checks as at file scope.
        binding = self.binding_for_expr(default) if default is not None else ("other",)
        if name in IMPLICIT_MODULES:
            possible = combine(identities(binding) + (("module", name),))
            return ("maybe_none", possible) if nullable(binding) else possible
        return ("maybe_none", ("other",)) if binding == ("none",) else binding

    def _visit_args_and_scope(self, args):
        for expr in [*args.defaults, *(d for d in args.kw_defaults if d is not None)]:
            self.visit(expr)
        for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
            if arg is not None and arg.annotation is not None:
                self.visit(arg.annotation)
        param_scope = {}
        pos_args = [*args.posonlyargs, *args.args]
        offset = len(pos_args) - len(args.defaults)
        for idx, arg in enumerate(pos_args):
            default = args.defaults[idx - offset] if idx >= offset else None
            param_scope[arg.arg] = self._param_binding(arg.arg, default)
        for arg, default in zip(args.kwonlyargs, args.kw_defaults):
            param_scope[arg.arg] = self._param_binding(arg.arg, default)
        for extra in (args.vararg, args.kwarg):
            if extra is not None:
                param_scope[extra.arg] = ("other",)
        return param_scope

    def visit_FunctionDef(self, node):
        for dec in node.decorator_list:
            self.visit(dec)
        param_scope = self._visit_args_and_scope(node.args)
        if node.returns is not None:
            self.visit(node.returns)
        self.current_scope()[node.name] = ("other",)
        self.scopes.append((False, param_scope))
        for stmt in node.body:
            self.visit(stmt)
        self.scopes.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        param_scope = self._visit_args_and_scope(node.args)
        self.scopes.append((False, param_scope))
        self.visit(node.body)
        self.scopes.pop()

    def visit_ClassDef(self, node):
        for expr in [*node.decorator_list, *node.bases, *node.keywords]:
            self.visit(expr)
        self.current_scope()[node.name] = ("other",)
        self.scopes.append((True, {}))
        for stmt in node.body:
            self.visit(stmt)
        self.scopes.pop()

    def _visit_comprehension(self, generators, body_nodes):
        self.visit(generators[0].iter)
        self.scopes.append((False, {}))
        for idx, gen in enumerate(generators):
            if idx:
                self.visit(gen.iter)
            self.bind_target(gen.target, ("other",))
            for cond in gen.ifs:
                self.visit(cond)
        for body_node in body_nodes:
            self.visit(body_node)
        self.scopes.pop()

    def visit_ListComp(self, node):
        self._visit_comprehension(node.generators, [node.elt])

    visit_SetComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp

    def visit_DictComp(self, node):
        self._visit_comprehension(node.generators, [node.key, node.value])

    def visit_Attribute(self, node):
        if not self.check_environ_ref(node, self.resolve(node)):
            self.generic_visit(node)

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            self.check_environ_ref(node, self.resolve(node))

    def visit_Call(self, node):
        if self.check_environ_ref(node, self.resolve(node)):
            for expr in [*node.args, *node.keywords]:
                self.visit(expr)
            return

        for callee in identities(self.resolve(node.func)):
            if callee[0] != "symbol":
                continue
            key = (callee[1], callee[2])
            label = f"{callee[1]}.{callee[2]}"
            if key in ALWAYS_INHERIT_LAUNCHERS:
                self.add(
                    "always-inherits",
                    node.lineno,
                    f"{label} always inherits the full parent environment; use subprocess.run(..., env=...) with an explicit allowlist like {ALLOWLIST_HINT}",
                )
            elif key in ENV_LAUNCHERS:
                pos_idx, variadic_last = ENV_LAUNCHERS[key]
                env_expr = next((kw.value for kw in node.keywords if kw.arg == "env"), None)
                positional = env_expr is None
                if positional:
                    env_expr = positional_env(node.args, pos_idx, variadic_last)
                if env_expr is None:
                    self.add(
                        "missing-env",
                        node.lineno,
                        f"{label} omits env= and inherits the full parent environment; pass an explicit allowlist like {ALLOWLIST_HINT}",
                    )
                elif self.is_nullable_env(env_expr):
                    self.add(
                        "none-env",
                        node.lineno,
                        f"{label} passes env=None and inherits the full parent environment; pass an explicit allowlist like {ALLOWLIST_HINT}",
                    )
                elif positional and key == ("subprocess", "Popen") and not isinstance(env_expr, ast.Dict):
                    self.add(
                        "unverified-env",
                        node.lineno,
                        f"{label} passes an unverified positional environment; use env= with an explicit allowlist like {ALLOWLIST_HINT}",
                    )
        self.generic_visit(node)


def analyze(path, text):
    try:
        tree = ast.parse(text, filename=path)
    except SyntaxError as error:
        lineno = error.lineno or 1
        return [{
            "path": path,
            "line": lineno,
            "code": "syntax-error",
            "message": f"{path}:{lineno}: Python syntax error prevents child-environment check ({error.msg})",
        }]
    analyzer = Analyzer(path, text, tree)
    analyzer.visit(tree)
    return analyzer.findings


results = []
for entry in json.load(sys.stdin):
    results.extend(analyze(entry["path"], entry["text"]))
json.dump(results, sys.stdout)
`;

function checkSources(files) {
  const stdout = execFileSync(PYTHON, ["-I", "-B", "-c", AST_CHECKER], {
    input: JSON.stringify(files),
    encoding: "utf8",
    env: {},
  });
  return JSON.parse(stdout);
}

function findingsByPath(entries) {
  const byPath = new Map(entries.map(({ path }) => [path, []]));
  for (const finding of checkSources(entries)) {
    byPath.get(finding.path).push(finding);
  }
  return byPath;
}

function runSyntheticParent(code, parentEnv) {
  const stdout = execFileSync(PYTHON, ["-I", "-B", "-c", code], {
    encoding: "utf8",
    env: parentEnv,
  });
  return JSON.parse(stdout);
}

test("the lines that #470, #502, and #567 fixed are refused with actionable diagnostics", () => {
  const regressions = [
    [
      "#470 omitted env=",
      'import subprocess\nsubprocess.run([*COLLECTOR_COMMAND, "verify", COLLECTOR], check=True, timeout=120)\nother(env=1)\n',
      "missing-env",
      2,
    ],
    [
      "#502 spread os.environ",
      'import os, subprocess\nsubprocess.run(["wrangler", "deploy"], env={**os.environ, "WRANGLER_SEND_METRICS": "false"})\n',
      "whole-environ",
      2,
    ],
    [
      "#502 denylist over os.environ.items()",
      'import os, subprocess\nclean_env = {key: value for key, value in os.environ.items()\n             if key not in ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN")}\nsubprocess.run(["bash", "smoke.sh"], env=clean_env)\n',
      "whole-environ",
      2,
    ],
    [
      "#567 spread os.environ then pop secrets",
      'import os, subprocess\nenvironment = {**os.environ, "WRANGLER_OUTPUT_FILE_PATH": str(output), "CI": "true"}\nenvironment.pop("CONSOLE_SMOKE_ACCESS_JWT", None)\nsubprocess.run(["wrangler", "deploy"], env=environment)\n',
      "whole-environ",
      2,
    ],
  ];
  const byPath = findingsByPath(regressions.map(([path, text]) => ({ path, text })));
  for (const [label, , expectedCode, expectedLine] of regressions) {
    const findings = byPath.get(label);
    assert.equal(findings.length, 1, label);
    assert.equal(findings[0].code, expectedCode, label);
    assert.equal(findings[0].line, expectedLine, label);
    assert.ok(findings[0].message.includes(ALLOWLIST_HINT), `${label}: ${findings[0].message}`);
  }
});

test("offline synthetic child proves env=None and direct run import inherit a fake sentinel while empty and named controls isolate it", () => {
  const FAKE_SENTINEL = "VELMORA_TEST_FAKE_SENTINEL";
  const NAMED_KEY = "VELMORA_TEST_NAMED_SETTING";
  const parentEnv = {
    [FAKE_SENTINEL]: "synthetic-sentinel-do-not-inherit",
    [NAMED_KEY]: "synthetic-named-value",
  };
  const dumpChild = 'import json, os; print(json.dumps(dict(os.environ)))';
  const childCmd = `[sys.executable, "-I", "-B", "-c", ${JSON.stringify(dumpChild)}]`;

  const unsafeFixtures = [
    [
      "subprocess.run with env=None",
      `import subprocess, sys\nsubprocess.run(${childCmd}, env=None, check=True)\n`,
      "none-env",
    ],
    [
      "from subprocess import run without env=",
      `from subprocess import run\nimport sys\nrun(${childCmd}, check=True)\n`,
      "missing-env",
    ],
    [
      "from subprocess import run with env=None",
      `from subprocess import run\nimport sys\nrun(${childCmd}, env=None, check=True)\n`,
      "none-env",
    ],
    [
      "from os import environ passed via dict(environ)",
      `from os import environ\nimport subprocess, sys\nsubprocess.run(${childCmd}, env=dict(environ), check=True)\n`,
      "whole-environ",
    ],
    [
      "positional default subprocess=subprocess without env=",
      `import subprocess, sys\ndef launch(subprocess=subprocess):\n    subprocess.run(${childCmd}, check=True)\nlaunch()\n`,
      "missing-env",
    ],
    [
      "positional default run=subprocess.run without env=",
      `import subprocess, sys\ndef launch(run=subprocess.run):\n    run(${childCmd}, check=True)\nlaunch()\n`,
      "missing-env",
    ],
    [
      "keyword-only default runner=subprocess.run without env=",
      `import subprocess, sys\ndef launch(*, runner=subprocess.run):\n    runner(${childCmd}, check=True)\nlaunch()\n`,
      "missing-env",
    ],
    [
      "aliased default runner bound to local alias without env=",
      `from subprocess import run as exec_cmd\nimport sys\ndef launch(runner=exec_cmd):\n    fn = runner\n    fn(${childCmd}, check=True)\nlaunch()\n`,
      "missing-env",
    ],
    [
      "keyword-only default runner=subprocess.run with env=None",
      `import subprocess, sys\ndef launch(*, runner=subprocess.run):\n    runner(${childCmd}, env=None, check=True)\nlaunch()\n`,
      "none-env",
    ],
  ];

  const emptyControl = `import subprocess, sys\nsubprocess.run(${childCmd}, env={}, check=True)\n`;
  const namedControl =
    `import os, subprocess, sys\n` +
    `subprocess.run(${childCmd}, env={${JSON.stringify(NAMED_KEY)}: os.environ[${JSON.stringify(NAMED_KEY)}]}, check=True)\n`;
  const directImportNamedControl =
    `from subprocess import run\nimport os, sys\n` +
    `run(${childCmd}, env={${JSON.stringify(NAMED_KEY)}: os.environ[${JSON.stringify(NAMED_KEY)}]}, check=True)\n`;
  const defaultEmptyControl =
    `import subprocess, sys\n` +
    `def launch(run=subprocess.run):\n    run(${childCmd}, env={}, check=True)\nlaunch()\n`;
  const defaultKwonlyAliasedNamedControl =
    `from subprocess import run as exec_cmd\nimport os, sys\n` +
    `def launch(*, runner=exec_cmd):\n    fn = runner\n    fn(${childCmd}, env={${JSON.stringify(NAMED_KEY)}: os.environ[${JSON.stringify(NAMED_KEY)}]}, check=True)\nlaunch()\n`;

  const byPath = findingsByPath([
    ...unsafeFixtures.map(([path, text]) => ({ path, text })),
    { path: "empty_control.py", text: emptyControl },
    { path: "named_control.py", text: namedControl },
    { path: "direct_named_control.py", text: directImportNamedControl },
    { path: "default_empty_control.py", text: defaultEmptyControl },
    { path: "default_kwonly_aliased_named_control.py", text: defaultKwonlyAliasedNamedControl },
  ]);

  for (const [label, fixture, expectedCode] of unsafeFixtures) {
    const received = runSyntheticParent(fixture, parentEnv);
    assert.equal(received[FAKE_SENTINEL], parentEnv[FAKE_SENTINEL], `${label}: child must observe fake sentinel`);
    const findings = byPath.get(label);
    assert.equal(findings.length, 1, `${label}: expected one finding, got ${JSON.stringify(findings)}`);
    assert.equal(findings[0].code, expectedCode, label);
    assert.ok(findings[0].message.includes(ALLOWLIST_HINT), `${label}: ${findings[0].message}`);
  }

  for (const [path, fixture] of [
    ["empty_control.py", emptyControl],
    ["default_empty_control.py", defaultEmptyControl],
  ]) {
    const received = runSyntheticParent(fixture, parentEnv);
    assert.equal(FAKE_SENTINEL in received, false, `${path}: empty env control must not inherit fake sentinel`);
    assert.equal(NAMED_KEY in received, false, `${path}: empty env control must not inherit named setting`);
    assert.deepEqual(byPath.get(path), [], path);
  }

  for (const [path, fixture] of [
    ["named_control.py", namedControl],
    ["direct_named_control.py", directImportNamedControl],
    ["default_kwonly_aliased_named_control.py", defaultKwonlyAliasedNamedControl],
  ]) {
    const received = runSyntheticParent(fixture, parentEnv);
    assert.equal(FAKE_SENTINEL in received, false, `${path}: named env control must not inherit fake sentinel`);
    assert.equal(received[NAMED_KEY], parentEnv[NAMED_KEY], `${path}: named env control must pass only the named setting`);
    assert.deepEqual(byPath.get(path), [], path);
  }
});

test("syntax-aware checks catch aliases, nested calls, nullable env expressions, os launchers, and syntax errors without string or comment false positives", () => {
  const refused = [
    ["aliased subprocess module", 'import subprocess as sp\nsp.run(["tool"], check=True)\n', "missing-env"],
    ["aliased Popen import", 'from subprocess import Popen as spawn\nspawn(["tool"])\n', "missing-env"],
    ["local alias of subprocess.run", 'import subprocess\nrunner = subprocess.run\nrunner(["tool"])\n', "missing-env"],
    ["positional-only default run=subprocess.run", 'import subprocess\ndef f(run=subprocess.run, /):\n    run(["tool"])\n', "missing-env"],
    ["keyword-only default module alias", 'import subprocess as sp\ndef f(*, mod=sp):\n    mod.run(["tool"])\n', "missing-env"],
    ["nested default propagation", 'import subprocess\ndef outer(runner=subprocess.run):\n    def inner(fn=runner):\n        fn(["tool"])\n', "missing-env"],
    ["lambda default run=subprocess.run", 'import subprocess\n(lambda run=subprocess.run: run(["tool"]))()\n', "missing-env"],
    ["default always-inherits launcher", 'import os\ndef f(run=os.system):\n    run("true")\n', "always-inherits"],
    ["conditional import of run used after branch", 'if flag:\n    from subprocess import run\nrun(["tool"])\n', "missing-env"],
    ["truthy module check preserves subprocess binding", 'import subprocess\nif subprocess:\n    subprocess.run(["tool"])\n', "missing-env"],
    ["nested env= in inner call", 'import subprocess\nsubprocess.run(build_cmd(env="staging"), check=True)\n', "missing-env"],
    ["env= only in string and comment", '# )\nimport subprocess\nsubprocess.run(["wrangler", "deploy", "--env="])  # env=x\n', "missing-env"],
    ["escaped triple quote hiding missing env=", 'import subprocess\nsubprocess.run(["""foo\\""" env=1 """], check=True)\n', "missing-env"],
    ["kwargs unpack hiding env=", 'import subprocess\nsubprocess.run(["tool"], **opts)\n', "missing-env"],
    ["local variable assigned None", 'import subprocess\nenv = None\nsubprocess.run(["tool"], env=env)\n', "none-env"],
    ["unguarded default env=None parameter", 'import subprocess\ndef run_tool(env=None):\n    subprocess.run(["tool"], env=env)\n', "none-env"],
    ["conditional None in branch", 'import subprocess\ndef run_tool(flag):\n    env = {}\n    if flag:\n        env = None\n    subprocess.run(["tool"], env=env)\n', "none-env"],
    ["loop that may run zero times leaves env=None", 'import subprocess\ndef run_tool(items, env=None):\n    for _ in items:\n        env = {}\n    subprocess.run(["tool"], env=env)\n', "none-env"],
    ["ternary expression returning None", 'import subprocess\nsubprocess.run(["tool"], env=settings if flag else None)\n', "none-env"],
    ["or None expression", 'import subprocess\nsubprocess.run(["tool"], env=settings or None)\n', "none-env"],
    ["positional None env on Popen", 'import subprocess\nsubprocess.Popen(["tool"], -1, None, None, None, None, None, True, False, None, None)\n', "none-env"],
    ["asyncio.create_subprocess_exec without env=", 'import asyncio\nasync def run_tool():\n    await asyncio.create_subprocess_exec("tool")\n', "missing-env"],
    ["asyncio.create_subprocess_shell with env=None", 'import asyncio\nasync def run_tool():\n    await asyncio.create_subprocess_shell("tool", env=None)\n', "none-env"],
    ["os.system", 'import os\nos.system("true")\n', "always-inherits"],
    ["from os import popen", 'from os import popen\npopen("true")\n', "always-inherits"],
    ["subprocess.getoutput", 'import subprocess\nsubprocess.getoutput("true")\n', "always-inherits"],
    ["os.execvp", 'import os\nos.execvp("true", ["true"])\n', "always-inherits"],
    ["pty.spawn", 'import pty\npty.spawn(["true"])\n', "always-inherits"],
    ["os.environb copy", 'import os\nenv = dict(os.environb)\n', "whole-environ"],
    ["aliased os.environ.copy()", 'import os as operating_system\nenv = operating_system.environ.copy()\n', "whole-environ"],
    ["aliased from os import environ", 'from os import environ as env_map\nenv = {**env_map, "CI": "true"}\n', "whole-environ"],
    ["iterating directly over os.environ", 'import os\nclean = {k: os.environ[k] for k in os.environ if k != "SECRET"}\n', "whole-environ"],
    ["dict union with os.environ", 'import os\nenv = os.environ | {"CI": "true"}\n', "whole-environ"],
    ["chained comparison reading os.environ", 'import os\nok = "PATH" in os.environ == {}\n', "whole-environ"],
    ["getattr(os, 'environ')", 'import os\nenv = dict(getattr(os, "environ"))\n', "whole-environ"],
    ["getattr(subprocess, 'run')", 'import subprocess\ngetattr(subprocess, "run")(["tool"])\n', "missing-env"],
    ["wildcard import from subprocess", 'from subprocess import *\n', "wildcard-import"],
    ["wildcard import from os", 'from os import *\n', "wildcard-import"],
    ["syntax error fails loudly", 'def broken(:\n', "syntax-error"],
  ];

  const allowed = [
    ["multiline call with parens in string and comment", "import subprocess\nsubprocess.run(['tool', ')'],  # :)\n  env = settings)\n"],
    ["escaped triple quote with explicit empty env", 'import subprocess\nsubprocess.run(["""x\\""""""], env={})\n'],
    ["single-key reads and membership checks on os.environ", 'import os\nok = "PATH" in os.environ and key not in os.environ\nval = os.environ.get("PATH", "")\nv2 = os.environ["PATH"]\n'],
    ["single-key reads on imported environ", 'from os import environ\nok = "PATH" in environ\nval = environ.get("PATH", "")\nv2 = environ["PATH"]\n'],
    ["os.environ and subprocess.run inside comments and strings", '# never pass os.environ directly\nmsg = "subprocess.run([\'tool\']) os.environ"\n'],
    ["shadowed local parameter named run", 'from subprocess import run\ndef f(run):\n    run(["not-subprocess"])\n'],
    ["shadowed keyword-only parameter without default", 'from subprocess import run\ndef f(*, run):\n    run(["not-subprocess"])\n'],
    ["guarded env=None default reassigned before call", 'import subprocess\ndef f(env=None):\n    if env is None:\n        env = {}\n    subprocess.run(["tool"], env=env)\n'],
    ["guarded env is not None branch", 'import subprocess\ndef f(env=None):\n    if env is not None:\n        subprocess.run(["tool"], env=env)\n'],
    ["guarded ternary coalescing None to empty dict", 'import subprocess\ndef f(env=None):\n    subprocess.run(["tool"], env={} if env is None else env)\n    subprocess.run(["tool"], env=env if env is not None else {})\n'],
    ["os.execve with explicit empty env", 'import os\nos.execve("/bin/true", ["true"], {})\n'],
    ["asyncio.create_subprocess_exec with explicit empty env", 'import asyncio\nasync def f():\n    await asyncio.create_subprocess_exec("tool", env={})\n'],
  ];

  const byPath = findingsByPath([
    ...refused.map(([path, text]) => ({ path, text })),
    ...allowed.map(([path, text]) => ({ path, text })),
  ]);

  for (const [label, , expectedCode] of refused) {
    const findings = byPath.get(label);
    assert.equal(findings.length, 1, `${label}: got ${JSON.stringify(findings)}`);
    assert.equal(findings[0].code, expectedCode, label);
  }
  for (const [label] of allowed) {
    assert.deepEqual(byPath.get(label), [], label);
  }
});

test("launcher bindings and environment arguments follow Python evaluation order", () => {
  const cases = [
    ["fallback module", "import subprocess as real\ndef launch(subprocess=None):\n    subprocess = subprocess or real\n    subprocess.run(cmd)\nlaunch()", "missing-env"],
    ["boolean alias", "launch = override or subprocess.run\nlaunch(cmd)", "missing-env"],
    ["opaque branch", "import fake_subprocess\nsubprocess = fake_subprocess if dry_run else identity(subprocess)\nsubprocess.run(cmd)", "missing-env"],
    ["qualified literal", "pkg.subprocess.run(cmd)", "missing-env"],
    ["opaque module", "subprocess = identity(subprocess)\nsubprocess.run(cmd)", "missing-env"],
    ["opaque module explicit env", "subprocess = identity(subprocess)\nsubprocess.run(cmd, env={})"],
    ["module parameter", "def launch(subprocess):\n    subprocess.run(cmd)\nlaunch(subprocess)", "missing-env"],
    ["optional keyword module", "def launch(*, subprocess=None):\n    if subprocess is not None:\n        subprocess.run(cmd)\nlaunch(subprocess=subprocess)", "missing-env"],
    ["safe module parameter", "def launch(subprocess):\n    subprocess.run(cmd, env={})\nlaunch(subprocess)"],
    ["conditional module", "import fake_subprocess\nsubprocess = fake_subprocess if dry_run else subprocess\nsubprocess.run(cmd)", "missing-env"],
    ["conditional function", "launch = subprocess.run if live else print\nlaunch(cmd)", "missing-env"],
    ["direct conditional call", "(print if dry_run else subprocess.run)(cmd)", "missing-env"],
    ["conditional module explicit env", "import fake_subprocess\nsubprocess = subprocess if live else fake_subprocess\nsubprocess.run(cmd, env={})"],
    ["conditional function explicit env", "launch = print if dry_run else subprocess.run\nlaunch(cmd, env={})"],
    ["nullable conditional launcher", "launch = subprocess.run if live else None\nif launch is not None:\n    launch(cmd)", "missing-env"],
    ["finally after failed import", "try:\n    import fake_subprocess as subprocess\nfinally:\n    subprocess.run(cmd)", "missing-env"],
    ["finally after failed alias", "launch = subprocess.run\ntry:\n    from fake_subprocess import run as launch\nfinally:\n    launch(cmd)", "missing-env"],
    ["finally after failed import explicit env", "try:\n    import fake_subprocess as subprocess\nfinally:\n    subprocess.run(cmd, env={})"],
    ["exception does not fall through", "import subprocess as sp\ntry:\n    import fake_subprocess as sp\nfinally:\n    cleanup()\nsp.run(cmd)"],
    ["exception does not fall through literal baseline", "try:\n    import fake_subprocess as subprocess\nfinally:\n    cleanup()\nsubprocess.run(cmd)", "missing-env"],
    ["suppressed import", "from contextlib import suppress\nwith suppress(ImportError):\n    import fake_subprocess as subprocess\nsubprocess.run(cmd)", "missing-env"],
    ["suppressed alias replacement", "import contextlib as ctx\nlaunch = print\nwith ctx.suppress(ImportError):\n    launch = subprocess.run\n    from fake_subprocess import run as launch\nlaunch(cmd)", "missing-env"],
    ["suppressed import explicit env", "from contextlib import suppress\nwith suppress(ImportError):\n    import fake_subprocess as subprocess\nsubprocess.run(cmd, env={})"],
    ["unmatched mode", "match mode:\n    case 'dry-run':\n        import fake_subprocess as subprocess\nsubprocess.run(cmd)", "missing-env"],
    ["guarded wildcard", "match mode:\n    case _ if dry_run:\n        import fake_subprocess as subprocess\nsubprocess.run(cmd)", "missing-env"],
    ["alternative cases", "match mode:\n    case 'live':\n        from subprocess import run\n    case _:\n        from fake_subprocess import run\nrun(cmd)", "missing-env"],
    ["exhaustive replacement", "import subprocess as sp\nmatch mode:\n    case 'dry-run':\n        import fake_subprocess as sp\n    case _:\n        import other_fake as sp\nsp.run(cmd)"],
    ["exhaustive replacement literal baseline", "match mode:\n    case 'dry-run':\n        import fake_subprocess as subprocess\n    case _:\n        import other_fake as subprocess\nsubprocess.run(cmd)", "missing-env"],
    ["explicit env after match", "match mode:\n    case 'dry-run':\n        import fake_subprocess as subprocess\nsubprocess.run(cmd, env={})"],
    ["dry run", "if dry_run:\n    import fake_subprocess as subprocess\nsubprocess.run(cmd)", "missing-env"],
    ["live branch first", "if live:\n    import subprocess as sp\nelse:\n    import fake_subprocess as sp\nsp.run(cmd)", "missing-env"],
    ["live branch last", "if dry_run:\n    from fake_subprocess import run\nelse:\n    from subprocess import run\nrun(cmd)", "missing-env"],
    ["two safe branches", "if dry_run:\n    import fake_subprocess as subprocess\nsubprocess.run(cmd, env={})"],
    ["conditional getattr", "if dry_run:\n    import fake_subprocess as subprocess\nlaunch = getattr(subprocess, 'run')\nlaunch(cmd)", "missing-env"],
    ["nullable module", "if disabled:\n    subprocess = None\nif subprocess is not None:\n    subprocess.run(cmd)", "missing-env"],
    ["tuple swap", "launch, other = subprocess.run, print\nlaunch, other = other, launch\nother(cmd)", "missing-env"],
    ["continue carries env", "env = {}\nfor item in [True, False]:\n    if item:\n        env = None\n        continue\n    subprocess.run(cmd, env=env)", "none-env"],
    ["continue carries alias", "launch = print\nwhile active:\n    if first:\n        launch = subprocess.run\n        continue\n    launch(cmd)", "missing-env"],
    ["break skips loop else", "env = {}\nfor item in items:\n    if item:\n        env = None\n        break\nelse:\n    env = {}\nsubprocess.run(cmd, env=env)", "none-env"],
    ["continue with reset", "for item in items:\n    env = {}\n    if item:\n        env = None\n        continue\n    subprocess.run(cmd, env=env)"],
    ["break does not repeat", "env = {}\nfor item in items:\n    subprocess.run(cmd, env=env)\n    env = None\n    break"],
    ["later iteration", "env = {}\nfor item in items:\n    subprocess.run(cmd, env=env)\n    env = None", "none-env"],
    ["third iteration", "env, later = {}, {}\nfor item in items:\n    subprocess.run(cmd, env=env)\n    env, later = later, None", "none-env"],
    ["normal exit", "try:\n    int('0')\nexcept ValueError:\n    subprocess = object()\nsubprocess.run(cmd)", "missing-env"],
    ["class iterable", "class C:\n    from subprocess import run\n    out = [x for x in run(cmd)]", "missing-env"],
    ["unknown expansion", "subprocess.Popen(cmd, *args, -1, None, None, None, None, None, True, False, '.')", "missing-env"],
    ["empty expansion", "subprocess.Popen(cmd, *(), -1, None, None, None, None, None, True, False, '.')", "missing-env"],
    ["explicit env", "subprocess.Popen(cmd, *args, env={})"],
    ["opaque positional env", "options = {}\nsubprocess.Popen(cmd, -1, None, None, None, None, None, True, False, None, options.get('env'))", "unverified-env"],
    ["positional env", "subprocess.Popen(cmd, *(), -1, None, None, None, None, None, True, False, '.', {})"],
    ["loop reset", "for item in items:\n    env = {}\n    subprocess.run(cmd, env=env)\n    env = None"],
    ["finally reset", "try:\n    env = None\nexcept ValueError:\n    pass\nfinally:\n    env = {}\nsubprocess.run(cmd, env=env)"],
  ];
  const entries = cases.map(([path, text]) => ({ path, text: `import subprocess\n${text}\n` }));
  const actual = checkSources(entries).map(({ path, code }) => [path, code]);
  assert.deepEqual(actual, cases.filter(([, , code]) => code).map(([path, , code]) => [path, code]));
});

function listPythonTools() {
  const raw = existsSync(join(root, ".git"))
    ? execFileSync("git", ["ls-files", "--", "apps/*.py", "workers/*.py"], { cwd: root, encoding: "utf8" }).split("\n")
    : ["apps", "workers"].flatMap((dir) =>
        readdirSync(join(root, dir), { recursive: true })
          .map((entry) => `${dir}/${entry.replaceAll("\\", "/")}`)
          .filter((entry) => entry.endsWith(".py") && !/(^|\/)(node_modules|\.venv|__pycache__)\//.test(entry)),
      );
  // The tools in ops/ are not checked yet: #551 adds one there that this check would refuse.
  return raw.filter((path) => path && !/(^|\/)(tests?|ops)\/|(^|\/)test_/.test(path));
}

test("the tools name each variable that a child process gets", () => {
  const sources = listPythonTools();
  assert.ok(sources.length > 10, `only ${sources.length} sources`);
  const found = checkSources(sources.map((path) => ({ path, text: readFileSync(join(root, path), "utf8") }))).map(
    ({ message }) => message,
  );
  assert.deepEqual(found, [], `name each variable the child needs, like ${ALLOWLIST_HINT}: os.environ holds every secret of the job`);
});
