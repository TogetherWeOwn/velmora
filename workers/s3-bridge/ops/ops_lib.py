"""Shared self-checking procedure engine for Velmora S3 bridge operations."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import datetime
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_REFUSED = 2

SAFE_INT_MAX = 2**53 - 1
KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


class OpsRefusal(Exception):
    """Raised when a precondition fails closed before any mutation."""


class OpsFailure(Exception):
    """Raised when an action or post-check fails."""


class NoAnswer(OpsFailure):
    """Raised when a request got no complete answer. The server may still have done it."""


@dataclass
class CheckResult:
    name: str
    ok: bool
    detail: str
    data: dict | None = None


@dataclass
class ActionRecord:
    action: str
    applied: bool
    detail: str
    data: dict | None = None


@dataclass
class RollbackPlan:
    command: str
    notes: str = ""
    automated: bool = False


@dataclass
class StepReport:
    command: str
    mode: str
    ok: bool
    pre_checks: list[CheckResult] = field(default_factory=list)
    actions: list[ActionRecord] = field(default_factory=list)
    post_checks: list[CheckResult] = field(default_factory=list)
    rollback: RollbackPlan = field(default_factory=lambda: RollbackPlan(command=""))
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def read_secret_file(path: str | Path, *, label: str = "secret file") -> str:
    p = Path(path)
    try:
        st = os.lstat(p)
    except OSError as exc:
        raise OpsRefusal(f"{label} unreadable: {exc.strerror}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise OpsRefusal(f"{label} must be a regular file, not a symlink or directory")
    if stat.S_IMODE(st.st_mode) != 0o600:
        raise OpsRefusal(f"{label} must have mode 0600")
    try:
        val = p.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        raise OpsRefusal(f"{label} unreadable: {reason}") from exc
    if not val:
        raise OpsRefusal(f"{label} is empty")
    return val


def parse_env_file(path: str | Path, *, label: str = "env file") -> dict[str, str]:
    raw = read_secret_file(path, label=label)
    env: dict[str, str] = {}
    for lineno, line in enumerate(raw.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "=" not in s:
            raise OpsRefusal(f"{label} line {lineno} is not KEY=VALUE")
        k, v = s.split("=", 1)
        k = k.strip()
        if not KEY_RE.match(k):
            raise OpsRefusal(f"{label} line {lineno} has invalid variable name")
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        env[k] = v
    return env


def read_json_file(path: str | Path, *, label: str = "JSON file") -> object:
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        raise OpsRefusal(f"{label} unreadable: {reason}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise OpsRefusal(f"{label} is not valid JSON: {exc.msg} (line {exc.lineno})") from exc


def write_private_file(path: str | Path, content: str, *, overwrite: bool = False) -> None:
    p = Path(path)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    fd = os.open(p, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def sql_literal(val: str) -> str:
    if "\x00" in val:
        raise OpsRefusal("SQL string literal contains NUL byte")
    return "'" + val.replace("'", "''") + "'"


def read_s3_creds(path: str | Path) -> tuple[str, str]:
    env = parse_env_file(path, label="S3 credentials file")
    kid = env.get("ACCESS_KEY_ID") or env.get("AWS_ACCESS_KEY_ID") or ""
    sec = env.get("SECRET_ACCESS_KEY") or env.get("AWS_SECRET_ACCESS_KEY") or ""
    if not kid or not sec:
        raise OpsRefusal("S3 credentials file must set ACCESS_KEY_ID and SECRET_ACCESS_KEY")
    return kid, sec


def sign_s3_headers(
    method: str,
    url: str,
    body: bytes,
    key_id: str,
    secret: str,
    *,
    region: str = "auto",
    extra: dict[str, str] | None = None,
    now: datetime.datetime | None = None,
) -> dict[str, str]:
    parsed = urllib.parse.urlsplit(url)
    host = parsed.netloc
    # The Worker checks the signature over the path as sent, so an escape is not encoded again.
    path = parsed.path or "/"
    q_pairs = sorted(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    canon_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}" for k, v in q_pairs
    )
    payload_hash = hashlib.sha256(body).hexdigest()
    ts = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    day = ts[:8]
    headers = {"host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": ts}
    if method == "PUT":
        # urllib adds a Content-Type to a body that has none, and the Worker refuses one that is not signed.
        headers["content-type"] = "application/octet-stream"
    for k, v in (extra or {}).items():
        headers[k.lower()] = v
    names = sorted(headers)
    canon_headers = "".join(f"{n}:{headers[n].strip()}\n" for n in names)
    signed = ";".join(names)
    canonical = "\n".join([method, path, canon_query, canon_headers, signed, payload_hash])
    scope = f"{day}/{region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", ts, scope, hashlib.sha256(canonical.encode("utf-8")).hexdigest()])
    derived = ("AWS4" + secret).encode("utf-8")
    for part in (day, region, "s3", "aws4_request"):
        derived = hmac.new(derived, part.encode("utf-8"), hashlib.sha256).digest()
    sig = hmac.new(derived, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    out = {k: v for k, v in headers.items() if k != "host"}
    out["Authorization"] = f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={sig}"
    return out


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    bytes_read: int | None = None

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> object:
        try:
            return json.loads(self.text())
        except json.JSONDecodeError as exc:
            raise OpsFailure(f"HTTP {self.status} response is not valid JSON: {exc.msg}") from exc


def json_object(value: object, *, label: str) -> dict:
    if not isinstance(value, dict):
        raise OpsFailure(f"{label} returned non-object JSON")
    return value


def require_nonneg_int(obj: dict, key: str, *, label: str) -> int:
    if key not in obj:
        raise OpsFailure(f"{label} missing integer field {key!r}")
    val = obj[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise OpsFailure(f"{label} field {key!r} must be a non-negative integer")
    return val


def require_bool(obj: dict, key: str, *, label: str) -> bool:
    if key not in obj:
        raise OpsFailure(f"{label} missing boolean field {key!r}")
    val = obj[key]
    if not isinstance(val, bool):
        raise OpsFailure(f"{label} field {key!r} must be a boolean")
    return val


def require_list(obj: dict, key: str, *, label: str) -> list:
    if key not in obj:
        raise OpsFailure(f"{label} missing array field {key!r}")
    val = obj[key]
    if not isinstance(val, list):
        raise OpsFailure(f"{label} field {key!r} must be a JSON array")
    return val


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _joined_headers(message: http.client.HTTPMessage) -> dict[str, str]:
    """A repeated field is one list: the Worker and its entry point each send a Server-Timing."""
    return {name.lower(): ", ".join(message.get_all(name) or []) for name in message}


class AdminClient:
    """Minimal stdlib HTTP client for Velmora /_admin/*, /v1/*, and S3 endpoints."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        timeout: float = 30.0,
        retry_delay_s: float = 1.0,
        max_retries: int = 3,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.retry_delay_s = retry_delay_s
        self.max_retries = max_retries

    @staticmethod
    def _redact_url_query(value: str) -> str:
        return re.sub(r"\?[^\s'\"<>]+", "?<redacted>", value)

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: object | None = None,
        raw_body: bytes | None = None,
        headers: dict[str, str] | None = None,
        retry_statuses: tuple[int, ...] = (),
        timeout: float | None = None,
        discard_body: bool = False,
    ) -> HttpResponse:
        url = path if path.startswith(("http://", "https://")) else f"{self.base_url}{path}"
        parsed_url = urllib.parse.urlsplit(url)
        req_headers: dict[str, str] = {}
        if self.token is not None:
            req_headers["Authorization"] = f"Bearer {self.token}"
        data: bytes | None = raw_body
        if json_body is not None:
            data = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        if headers:
            req_headers.update(headers)
        has_auth = any(k.lower() == "authorization" for k in req_headers)
        query_lower = parsed_url.query.lower()
        has_signed_query = any(
            tok in query_lower
            for tok in ("x-amz-signature=", "x-amz-credential=", "x-amz-security-token=", "awsaccesskeyid=")
        )
        if (has_auth or has_signed_query) and parsed_url.scheme != "https" and (parsed_url.hostname or "").lower() not in LOOPBACK_HOSTS:
            kind = "Authorization" if has_auth else "signed query credentials"
            raise OpsRefusal(f"refusing to send {kind} over non-HTTPS URL: {parsed_url.scheme}://{parsed_url.netloc}")

        attempts = self.max_retries + 1 if retry_statuses else 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
            try:
                with _NO_REDIRECT_OPENER.open(req, timeout=timeout or self.timeout) as resp:
                    if discard_body:
                        discarded = 0
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            discarded += len(chunk)
                        return HttpResponse(
                            status=resp.status,
                            headers=_joined_headers(resp.headers),
                            body=b"",
                            bytes_read=discarded,
                        )
                    body = resp.read()
                    return HttpResponse(
                        status=resp.status,
                        headers=_joined_headers(resp.headers),
                        body=body,
                        bytes_read=len(body),
                    )
            except urllib.error.HTTPError as exc:
                try:
                    if discard_body:
                        body = exc.read(65536)
                        extra_read = len(body)
                        while True:
                            chunk = exc.read(65536)
                            if not chunk:
                                break
                            extra_read += len(chunk)
                    else:
                        body = exc.read()
                        extra_read = len(body)
                except (http.client.HTTPException, OSError):
                    body = b""
                    extra_read = 0
                resp = HttpResponse(
                    status=exc.code,
                    headers=_joined_headers(exc.headers),
                    body=body,
                    bytes_read=extra_read,
                )
                if exc.code in retry_statuses and attempt + 1 < attempts:
                    if self.retry_delay_s > 0:
                        time.sleep(self.retry_delay_s)
                    continue
                return resp
            except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
                last_exc = exc
                detail = getattr(exc, "reason", None) or str(exc) or type(exc).__name__
                if retry_statuses and attempt + 1 < attempts:
                    if self.retry_delay_s > 0:
                        time.sleep(self.retry_delay_s)
                    continue
                safe_path = self._redact_url_query(path)
                safe_detail = self._redact_url_query(str(detail))
                raise NoAnswer(f"HTTP {method} {safe_path} transport error: {safe_detail}") from exc
        safe_path = self._redact_url_query(path)
        safe_last = self._redact_url_query(str(last_exc))
        raise OpsFailure(f"HTTP {method} {safe_path} failed after retries: {safe_last}")

    def get_json(self, path: str, *, expected: tuple[int, ...] = (200,)) -> tuple[int, object]:
        resp = self.request("GET", path)
        if resp.status not in expected:
            raise OpsFailure(f"GET {path} returned HTTP {resp.status}: {resp.text()[:240]}")
        return resp.status, resp.json()

    def get_status(self) -> dict:
        _, payload = self.get_json("/_admin/status")
        if not isinstance(payload, dict):
            raise OpsFailure("GET /_admin/status returned non-object JSON")
        return payload

    def list_all_keys(self) -> list[dict]:
        keys: list[dict] = []
        after: str | None = None
        seen: set[str] = set()
        while True:
            path = "/_admin/keys"
            if after:
                path += "?" + urllib.parse.urlencode({"after": after})
            _, payload = self.get_json(path)
            if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
                raise OpsFailure("GET /_admin/keys returned unexpected payload")
            for item in payload["keys"]:
                keys.append(item)
            nxt = payload.get("next")
            if not nxt:
                break
            if nxt in seen:
                raise OpsFailure("GET /_admin/keys pagination cursor repeated")
            seen.add(nxt)
            after = str(nxt)
        return keys


class PsqlRunner:
    """Runs PostgreSQL queries via psql with credentials kept strictly in env."""

    def __init__(self, pg_env_file: str | Path, *, psql_bin: str = "psql") -> None:
        self.env_vars = parse_env_file(pg_env_file, label="pg env file")
        self.psql_bin = psql_bin

    def _subprocess_env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        env.update(self.env_vars)
        return env

    def query_tsv(self, sql: str) -> list[list[str]]:
        try:
            proc = subprocess.run(
                [self.psql_bin, "-X", "-q", "-A", "-t", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-c", sql],
                env=self._subprocess_env(),
                capture_output=True,
                text=False,
                check=False,
            )
        except OSError as exc:
            raise OpsFailure(f"psql binary {self.psql_bin!r} failed: {exc.strerror or exc}") from exc
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()[:240]
            raise OpsFailure(f"psql exited {proc.returncode}: {err}")
        rows: list[list[str]] = []
        # Read raw bytes and split only on '\n' so CR, U+0085, and U+2028 stay inside field values.
        stdout_text = proc.stdout.decode("utf-8", errors="replace")
        for line in stdout_text.split("\n"):
            if line == "":
                continue
            rows.append(line.split("\t"))
        return rows

    def query_json_rows(self, sql: str) -> list[dict]:
        wrapped = (
            "SELECT COALESCE(json_agg(t), '[]'::json)::text "
            f"FROM ({sql.rstrip().rstrip(';')}) AS t;"
        )
        try:
            proc = subprocess.run(
                [self.psql_bin, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", wrapped],
                env=self._subprocess_env(),
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            raise OpsFailure(f"psql binary {self.psql_bin!r} failed: {exc.strerror or exc}") from exc
        if proc.returncode != 0:
            raise OpsFailure(f"psql exited {proc.returncode}: {proc.stderr.strip()[:240]}")
        text = proc.stdout.strip() or "[]"
        data = json.loads(text)
        if not isinstance(data, list):
            raise OpsFailure("psql json_agg did not return a JSON array")
        return data

    def execute(self, sql: str) -> str:
        try:
            proc = subprocess.run(
                [self.psql_bin, "-X", "-q", "-v", "ON_ERROR_STOP=1", "-c", sql],
                env=self._subprocess_env(),
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            raise OpsFailure(f"psql binary {self.psql_bin!r} failed: {exc.strerror or exc}") from exc
        if proc.returncode != 0:
            raise OpsFailure(f"psql execute exited {proc.returncode}: {proc.stderr.strip()[:240]}")
        return proc.stdout.strip()


def run_procedure(
    command: str,
    *,
    dry_run: bool,
    pre_check,
    apply_fn,
    post_check,
    rollback_builder,
    mode_label: str | None = None,
) -> tuple[int, StepReport]:
    mode = mode_label or ("dry-run" if dry_run else "apply")
    report = StepReport(command=command, mode=mode, ok=False)
    ctx: dict = {}
    try:
        checks = pre_check(ctx)
        report.pre_checks.extend(checks)
        report.rollback = rollback_builder(ctx)
        failed = [c for c in checks if not c.ok]
        if failed:
            report.error = "; ".join(f"{c.name}: {c.detail}" for c in failed)
            return EXIT_REFUSED, report
    except OpsRefusal as exc:
        report.pre_checks.append(CheckResult("precondition", False, str(exc)))
        report.rollback = rollback_builder(ctx)
        report.error = str(exc)
        return EXIT_REFUSED, report
    except OpsFailure as exc:
        report.pre_checks.append(CheckResult("precondition", False, str(exc)))
        report.rollback = rollback_builder(ctx)
        report.error = str(exc)
        return EXIT_FAILED, report

    if dry_run:
        actions = apply_fn(ctx, True)
        report.actions.extend(actions)
        report.rollback = rollback_builder(ctx)
        report.ok = True
        return EXIT_OK, report

    try:
        actions = apply_fn(ctx, False)
        report.actions.extend(actions)
        ctx.pop("_actions", None)
        report.rollback = rollback_builder(ctx)
        posts = post_check(ctx)
        report.post_checks.extend(posts)
        failed_post = [c for c in posts if not c.ok]
        if failed_post:
            report.error = "; ".join(f"{c.name}: {c.detail}" for c in failed_post)
            return EXIT_FAILED, report
        report.ok = True
        return EXIT_OK, report
    except (Exception, KeyboardInterrupt) as exc:
        # However the command stops, the report keeps what was done and the way back.
        report.actions.extend(ctx.get("_actions") or [])
        report.rollback = rollback_builder(ctx)
        if isinstance(exc, (OpsRefusal, OpsFailure)):
            report.error = str(exc)
        elif isinstance(exc, KeyboardInterrupt):
            report.error = "interrupted before the end"
        else:
            traceback.print_exc()
            report.error = f"unexpected {type(exc).__name__}: {exc}"
        return EXIT_REFUSED if isinstance(exc, OpsRefusal) else EXIT_FAILED, report


def emit_report(code: int, report: StepReport) -> int:
    json.dump(report.to_dict(), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return code
