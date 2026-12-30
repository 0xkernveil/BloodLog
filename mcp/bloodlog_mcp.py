#!/usr/bin/env python3
"""Read-only local BloodLog MCP server. Only newline-delimited JSON-RPC goes to stdout."""
# Transport adapted from BloodTriage (MIT, copyright 2026 0xkernveil).
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, suppress
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
SERVER = {"name": "bloodlog", "version": "0.4.0"}
VERSIONS = ("2025-11-25", "2025-06-18", "2024-11-05")
MAX_LINE = 65536
MAX_OUTPUT = 2 * 1024 * 1024
MAX_PENDING = 8
CAPABILITIES = {"tools": {"listChanged": False}}
TEXT = {"type": "string", "minLength": 1, "maxLength": 4096}
PATHS = {"type": "array", "items": TEXT, "minItems": 1, "maxItems": 32,
         "description": "Relative paths to regular files beneath the configured root"}
FORMATS = ["ndjson", "json", "otlp", "csv", "raw", "syslog", "auditd"]
INPUT = {"files": PATHS, "input": {"type": "string", "enum": FORMATS}}
FILTER = {**INPUT, "where": TEXT}
BUCKETS = ["1m", "5m", "15m", "1h", "1d"]
PROFILE_LIMITS = {"max_depth": 16, "max_fields": 16384, "max_distinct": 100000,
                  "max_value_bytes": 65536, "top_values": 100}
PROFILE_OPTIONS = {name: {"type": "integer", "minimum": 1, "maximum": limit}
                   for name, limit in PROFILE_LIMITS.items()}


def tool(name, description, props, *required):
    return {"name": "bloodlog_" + name, "description": description,
            "inputSchema": {"type": "object", "required": list(required), "properties": props,
                            "additionalProperties": False},
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}}


TOOLS = [
    tool("scan", "Read matching events, optionally projecting comma-separated fields.",
         {**FILTER, "select": TEXT}, "files"),
    tool("count", "Count matching events, optionally by key.", {**FILTER, "group_by": TEXT}, "files"),
    tool("query", "Run one SELECT over logs. Use LIMIT for large results.", {**INPUT, "sql": TEXT}, "files", "sql"),
    tool("timeline", "Count events in UTC time buckets.",
         {**FILTER, "bucket": {"type": "string", "enum": BUCKETS}, "group_by": TEXT, "time": TEXT},
         "files", "bucket"),
    tool("profile", "Summarize field presence, JSON types and frequent scalar values. Check distinct_truncated.",
         {**FILTER, "time": TEXT, "since": TEXT, "until": TEXT, **PROFILE_OPTIONS}, "files"),
    tool("sigma_check", "Compile Sigma YAML files and report diagnostics.", {"rules": PATHS}, "rules"),
    tool("sigma_run", "Match Sigma YAML rules against local events.", {**FILTER, "rules": PATHS, "correlation": TEXT}, "files", "rules"),
    tool("tree", "Reconstruct process lineage in input order.", FILTER, "files"),
]


class ToolError(Exception):
    pass


def pinned_file(root, name, stack):
    # Walk from an already-open directory. Never reopen the original path after validation.
    if not name.isprintable() or "\\" in name or any(
            part in ("", ".", "..") or part.startswith("-") for part in name.split("/")):
        raise ToolError("Expected a relative file path beneath --root")
    parent = root
    parts = name.split("/")
    flags = os.O_RDONLY | os.O_NOFOLLOW
    with ExitStack() as dirs:
        for folder in parts[:-1]:
            parent = os.open(folder, flags | os.O_DIRECTORY, dir_fd=parent)
            dirs.callback(os.close, parent)
        fd = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=parent)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ToolError("Only regular files without links are allowed")
        return fd


def native_input(path):
    name = Path(path).name.lower()
    if name == "syslog" or name.endswith(".syslog"):
        return "syslog"
    if name.endswith((".audit", ".auditd", "audit.log")):
        return "auditd"
    if name.endswith((".otlp", ".otlp.json")):
        return "otlp"
    if name.endswith(".json"):
        return "json"
    return "csv" if name.endswith(".csv") else "ndjson"


def command(config, name, args, stack):
    schema = next(t["inputSchema"] for t in TOOLS if t["name"] == name)
    props = schema["properties"]
    if (not isinstance(args, dict) or set(args) - props.keys()
            or not set(schema["required"]).issubset(args)):
        raise ToolError("Missing or unexpected argument")
    for key, value in args.items():
        if props[key]["type"] == "integer":
            if type(value) is not int or not props[key]["minimum"] <= value <= props[key]["maximum"]:
                raise ToolError("Invalid " + key)
            continue
        many = props[key] == PATHS
        if many and (not isinstance(value, list) or not 1 <= len(value) <= 32):
            raise ToolError("Expected 1 to 32 paths")
        for item in value if many else [value]:
            if not isinstance(item, str) or not 1 <= len(item) <= 4096 or "\x00" in item:
                raise ToolError("Expected a nonempty string up to 4096 characters")
            if "enum" in props[key] and item not in props[key]["enum"]:
                raise ToolError("Invalid " + key)
    op = name.removeprefix("bloodlog_")
    cmd = [config.binary, {"sigma_run": "sigma", "sigma_check": "sigma-check"}.get(op, op)]
    fds = []

    def operand(path):
        fd = pinned_file(config.root_fd, path, stack)
        fds.append(fd)
        return f"/dev/fd/{fd}"

    for path in args.get("rules", []):
        if op == "sigma_run":
            cmd.append("--rule")
        cmd.append(operand(path))
    if "correlation" in args:
        cmd.extend(["--correlation", operand(args["correlation"])])
    if op != "sigma_check":
        if op == "query":
            cmd.append(args["sql"])
        # Descriptor paths have no suffix. Infer only native text formats.
        kind = args.get("input")
        if not kind:
            kinds = {native_input(path) for path in args["files"]}
            if len(kinds) != 1:
                raise ToolError("Supply one input format per call")
            kind = kinds.pop()
        cmd.extend(["--format", "json", "--input", kind, "--threads", "1",
                    "--max-buffer-bytes", str(MAX_OUTPUT)])
        for option in ("where", "select", "group_by", "bucket", "time", "since", "until", *PROFILE_LIMITS):
            if option in args:
                cmd.extend(["--" + option.replace("_", "-"), str(args[option])])
        cmd.append("--")
        cmd.extend(operand(path) for path in args["files"])
    return cmd, fds


def terminate(proc):
    # The group may disappear or become inaccessible as the child exits.
    # Never replace the output, cancellation or deadline error with a cleanup error.
    try:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            with suppress(OSError):
                if proc.poll() is None:
                    proc.kill()
    finally:
        with suppress(OSError, subprocess.TimeoutExpired):
            proc.wait(timeout=2)


def run_cli(cmd, fds, timeout, cancelled):
    if cancelled.is_set():
        raise ToolError("Cancelled")
    deadline = time.monotonic() + timeout
    # A preexec_fn would be unsafe in the threaded server.
    limited = [sys.executable, "-I", "-S", HERE / "limit_exec.py", str(timeout), *cmd]
    proc = subprocess.Popen(limited, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, pass_fds=fds, env={"LC_ALL": "C"},
                            start_new_session=True)
    data = bytearray()
    try:
        with proc.stdout, selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            eof = False
            while True:
                if cancelled.is_set():
                    raise ToolError("Cancelled")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ToolError("Scan timed out. Narrow the selection or increase --timeout.")
                interval = min(0.1, remaining)
                if eof:
                    # Output can close before exit. Keep checking cancellation.
                    try:
                        status = proc.wait(timeout=interval)
                        break
                    except subprocess.TimeoutExpired:
                        continue
                if not selector.select(interval):
                    continue
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    eof = True
                    continue
                data.extend(chunk)
                if len(data) > MAX_OUTPUT:
                    raise ToolError("Report exceeds 2 MiB. Narrow the selection.")
    except BaseException:
        terminate(proc)
        raise
    # Cancellation can arrive during the final wait. The child is already reaped.
    if cancelled.is_set():
        raise ToolError("Cancelled")
    if status and data.rstrip().endswith(b"--max-buffer-bytes)"):
        if b"event output exceeds" in data:
            raise ToolError("Report exceeds 2 MiB. Narrow the selection.")
        if b"profile byte limit" in data:
            raise ToolError("Profile exceeds the 2 MiB budget. Reduce depth, distinct values or value size.")
        raise ToolError("Group or DISTINCT limit exceeded. Reduce the key count or size (2 MiB budget).")
    return status, data.decode("utf-8", errors="replace").strip()


def encode(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("Non-JSON numeric constant")


class Server:
    def __init__(self, config, pool):
        self.config = config
        self.pool = pool
        self.initialized = False
        self.pending = {}
        self.idle = threading.Event()
        self.idle.set()
        self.lock = threading.RLock()

    def send(self, ident, **payload):
        with self.lock:
            sys.stdout.write(encode({"jsonrpc": "2.0", "id": ident, **payload}) + "\n")
            sys.stdout.flush()

    def error(self, ident, code, message, **extra):
        self.send(ident, error={"code": code, "message": message, **extra})

    def call(self, ident, name, args, cancelled):
        try:
            with ExitStack() as stack:
                cmd, fds = command(self.config, name, args, stack)
                status, text = run_cli(cmd, fds, self.config.timeout, cancelled)
            response = {"isError": status != 0, "content": [{"type": "text", "text": text or "No output"}]}
        except (ToolError, ValueError, OSError, subprocess.SubprocessError, RecursionError) as exc:
            text = str(exc) if isinstance(exc, ToolError) else "Cannot open a regular file beneath --root or run BloodLog"
            response = {"isError": True, "content": [{"type": "text", "text": text}]}
        with self.lock:
            self.pending.pop(ident, None)
            if not self.pending:
                self.idle.set()
            if not cancelled.is_set():
                self.send(ident, result=response)

    def handle(self, request):
        if (not isinstance(request, dict) or request.get("jsonrpc") != "2.0" or
                not isinstance(request.get("method"), str)):
            return self.error(None, -32600, "Invalid Request")
        ident = request.get("id")
        method = request["method"]
        params = request.get("params", {})
        if "id" not in request:
            if method == "notifications/cancelled" and isinstance(params, dict):
                key = params.get("requestId")
                with self.lock:
                    if type(key) in (str, int) and key in self.pending:
                        self.pending[key].set()
            return
        if type(ident) not in (int, str):
            return self.error(None, -32600, "Invalid request ID")
        with self.lock:
            if ident in self.pending:
                return self.error(ident, -32600, "Duplicate active request ID")
        if not isinstance(params, dict) or not isinstance(params.get("_meta", {}), dict):
            return self.error(ident, -32602, "Invalid params")
        if method == "initialize":
            version = params.get("protocolVersion")
            self.initialized = True
            return self.send(ident, result={"protocolVersion": version if version in VERSIONS else VERSIONS[0],
                                            "serverInfo": SERVER, "capabilities": CAPABILITIES})
        if not self.initialized:
            return self.error(ident, -32600, "Initialize the session first")
        if method == "ping":
            return self.send(ident, result={})
        if method == "tools/list":
            return self.send(ident, result={"tools": TOOLS})
        if method != "tools/call":
            return self.error(ident, -32601, "Method not found")
        name = params.get("name")
        if name not in [tool["name"] for tool in TOOLS]:
            return self.error(ident, -32602, "Unknown tool")
        with self.lock:
            if len(self.pending) >= MAX_PENDING:
                return self.send(ident, result={"isError": True, "content": [
                    {"type": "text", "text": "Queue full. Try again after a scan finishes."}]})
            cancelled = threading.Event()
            self.idle.clear()
            self.pending[ident] = cancelled
            self.pool.submit(self.call, ident, name, params.get("arguments", {}), cancelled)

    def serve(self, source):
        while line := source.readline(MAX_LINE + 1):
            if len(line) > MAX_LINE:
                while line and not line.endswith(b"\n"):
                    line = source.readline(MAX_LINE + 1)
                self.error(None, -32600, "Request exceeds 64 KiB")
                continue
            try:
                request = json.loads(line.decode("utf-8"), object_pairs_hook=reject_duplicates,
                                     parse_constant=reject_constant)
            except (ValueError, RecursionError):
                self.error(None, -32700, "Parse error")
                continue
            self.handle(request)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=HERE.parent / "build" / "bloodlog")
    parser.add_argument("--root", type=Path, required=True, help="Trusted log and rule directory")
    parser.add_argument("--timeout", type=int, default=120, help="Scanner time limit in seconds (1–600)")
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    args.root = args.root.resolve()
    if not args.root.is_dir() or args.root == args.root.parent:
        parser.error("--root must be an existing directory other than the filesystem root")
    if not 1 <= args.timeout <= 600:
        parser.error("--timeout must be between 1 and 600 seconds")
    def interrupt(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    with ExitStack() as stack:
        args.root_fd = os.open(args.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, args.root_fd)
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))
        server = Server(args, pool)
        try:
            server.serve(sys.stdin.buffer)
            # Finish a bounded, already buffered response on EOF. A client
            # disconnect must not leave queries running indefinitely.
            server.idle.wait(timeout=1.5)
        except (KeyboardInterrupt, BrokenPipeError):
            pass
        finally:
            with server.lock:
                for cancelled in server.pending.values():
                    cancelled.set()


if __name__ == "__main__":
    main()
