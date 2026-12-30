"""Black-box MCP tests using the real server, CLI and OS file descriptors."""
import json
import os
from pathlib import Path
import runpy
import select
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "mcp/bloodlog_mcp.py"


class MCP(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "logs"
        self.root.mkdir()
        (self.root / "events").write_bytes((ROOT / "examples/processes.ndjson").read_bytes())
        rules = self.root / "rules"
        rules.mkdir()
        (rules / "test.yml").write_bytes((ROOT / "examples/rules/process.yml").read_bytes())
        self.proc = subprocess.Popen([sys.executable, "-I", SERVER, "--root", self.root],
                                     cwd=tmp.name, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, bufsize=0)
        self.addCleanup(self.close)
        self.seq = 0
        self.init = self.request("initialize", {"protocolVersion": "2025-11-25",
                                                "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def close(self):
        self.proc.stdin.close()
        try:
            self.assertEqual(self.proc.wait(timeout=5), 0)
            self.assertEqual(self.proc.stderr.read(), b"")
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()
            self.proc.stdout.close()
            self.proc.stderr.close()

    def send(self, value):
        self.proc.stdin.write(json.dumps(value).encode() + b"\n")

    def read(self):
        self.assertTrue(select.select([self.proc.stdout], [], [], 10)[0], "MCP timed out")
        reply = json.loads(self.proc.stdout.readline())
        self.assertEqual(reply["jsonrpc"], "2.0")
        return reply

    def request(self, method, params):
        self.seq += 1
        self.send({"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params})
        response = self.read()
        self.assertEqual(response["id"], self.seq)
        return response

    def call(self, tool, error=False, **args):
        reply = self.request("tools/call", {"name": "bloodlog_" + tool, "arguments": args})["result"]
        self.assertEqual(reply["isError"], error, reply)
        text = reply["content"][0]["text"]
        return text if error else json.loads(text)

    def test_otlp_native_input(self):
        path = self.root / "logs.otlp.json"
        files = [path.name]
        record = {"timeUnixNano": "1700000000000000001", "body": {"kvlistValue": {
            "values": [{"key": "value", "value": {"intValue": "123"}}]}}}
        path.write_text(json.dumps({"resourceLogs": [{"scopeLogs": [{"logRecords": [record]}]}]}))
        event, = self.call("scan", files=files)
        self.assertEqual(event["body"]["value"], 123)
        self.assertTrue(event["timestamp"].endswith(".000000001Z"))
        self.assertEqual(self.call("profile", files=files, input="otlp")["events"], 1)
        self.assertEqual(self.call("query", files=files, sql="select count(distinct body.value) from logs"),
                         [{"count_distinct": 1}])
        path.write_text('{"resourceLogs": [')
        self.call("scan", files=files, error=True)
        path.write_text('{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"' +
                        "x" * (8 << 20) + '"}}]}]}]}')
        self.call("scan", files=files, error=True)

    def test_otlp_sigma_window(self):
        root = ROOT / "examples/correlation"
        (self.root / "base.yml").write_text((root / "auth.yml").read_text().replace("event:", "body:"))
        (self.root / "window.yml").write_text((root / "count.yml").read_text().replace("[host, user]", "[severityText]"))
        records = [{"timeUnixNano": str(1700000000000000000 + i), "severityText": "WARN",
                    "body": {"stringValue": "failure"}} for i in range(3)]
        (self.root / "events").write_text(json.dumps({"resourceLogs": [{"scopeLogs": [{"logRecords": records}]}]}))
        args = dict(files=["events"], rules=["base.yml"], input="otlp")
        self.assertEqual(len(self.call("sigma_run", **args, correlation="window.yml")), 1)
        self.call("sigma_run", **args, correlation="../window.yml", error=True)

    def test_handshake_and_catalog(self):
        self.assertEqual(self.init["result"]["protocolVersion"], "2025-11-25")
        tools = self.request("tools/list", {})["result"]["tools"]
        self.assertEqual({t["name"] for t in tools}, {"bloodlog_" + s for s in
                         ("scan", "count", "query", "timeline", "profile", "sigma_check", "sigma_run", "tree")})
        self.assertEqual(len(tools), 8)
        self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in tools))

    def test_version_fallback_and_no_discovery(self):
        for version in ("2026-07-28", "2025-03-26"):
            response = self.request("initialize", {"protocolVersion": version})["result"]
            self.assertEqual(response["protocolVersion"], "2025-11-25")
        self.assertEqual(self.request("server/discover", {})["error"]["code"], -32601)
        self.assertEqual(set(self.request("tools/list", {})["result"]), {"tools"})

    def test_protocol_errors_and_recovery(self):
        self.assertNotEqual(self.request("initialize", {"protocolVersion": "2025-03-26"})
                            ["result"]["protocolVersion"], "2025-03-26")
        self.send([{"jsonrpc": "2.0", "id": 9, "method": "ping"}])
        self.assertEqual(self.read()["error"]["code"], -32600)
        self.proc.stdin.write(b'{"id":1,"id":2}\n')
        self.assertEqual(self.read()["error"]["code"], -32700)
        self.send({"a": "x" * 66000})
        self.assertEqual(self.read()["error"]["code"], -32600)
        self.assertEqual(self.request("ping", {})["result"], {})
        self.assertEqual(self.request("tools/call", {"name": "delete"})["error"]["code"], -32602)

    def test_real_native_tools(self):
        files = ["events"]
        self.assertEqual(self.call("count", files=files), [{"count": 4}])
        self.assertEqual(len(self.call("scan", files=files, where="ProcessId=20", select="host")), 1)
        self.assertEqual(self.call("query", files=files, sql="select count(distinct host) from logs"),
                         [{"count_distinct": 2}])
        self.assertEqual(self.call("timeline", files=files, bucket="1m")[0]["count"], 4)
        self.assertTrue(self.call("tree", files=files))
        (self.root / "other.csv").write_text("host,ts\nlab,22\n")
        self.assertEqual(self.call("scan", files=["other.csv"], select="host"), [{"host": "lab"}])
        self.assertEqual(self.call("count", files=["events", "events"]), [{"count": 8}])
        self.call("query", error=True, files=files, sql="DROP TABLE logs")

    def test_profile_infers_native_log_names(self):
        for name, kind, line in [
                ("syslog", "syslog", "Oct  9 10:11:12 host app: hello"),
                ("audit.log", "auditd", 'type=SYSCALL msg=audit(1710000000.017:123): pid=27')]:
            with self.subTest(name=name):
                (self.root / name).write_text(line)
                expected = self.call("profile", files=[name], input=kind)
                self.assertEqual(self.call("profile", files=[name]), expected)

    def test_profile_bounds_and_filters(self):
        events = [{"service": "auth", "at": i, "http": {"status": status}, "host": host}
                  for i, (status, host) in enumerate([(200, "x"), (401, "b"), (403, "a"), (401, "long"), (500, "z")])]
        events.append({"at": 1, "service": "web", "extra": True})
        (self.root / "service.json").write_text(json.dumps(events))
        report = self.call("profile", files=["service.json"], where="service=auth", time="at", since="1", until="4",
                           max_depth=2, max_fields=5, top_values=1, max_value_bytes=3, max_distinct=2)
        self.assertEqual((report["events"], report["field_count"], report["fields_truncated"]), (3, 5, False))
        fields = {f["field"]: f for f in report["fields"]}
        self.assertEqual(fields["http.status"]["types"], {"int": 3})
        self.assertEqual(fields["http.status"]["top_values"], [{"value": 401, "count": 2}])
        self.assertEqual(fields["host"]["top_values"], [{"value": "a", "count": 1}])
        self.assertTrue(fields["host"]["distinct_truncated"])
        self.assertEqual(fields["host"]["oversized_values"], 1)
        self.assertIn("--max-fields", self.call("profile", error=True, files=["service.json"], max_fields=1))
        self.assertEqual(self.call("profile", files=["service.json"], where="host=missing")["fields"], [])

    def test_profile_rejects_invalid_limits_and_unsafe_options(self):
        for key, maximum in {"max_fields": 16384, "max_depth": 16, "max_distinct": 100000,
                             "max_value_bytes": 65536, "top_values": 100}.items():
            for bad in (True, "1", 1.0, None, 0, maximum + 1):
                with self.subTest(key=key, bad=bad):
                    self.call("profile", error=True, files=["events"], **{key: bad})
        for extra in ({"output": "created"}, {"vrl": "events"}, {"args": ["-o", "created"]},
                      {"format": "html"}, {"input": "parquet"}, {"max_buffer_bytes": 99999999}):
            self.call("profile", error=True, files=["events"], **extra)
        self.call("profile", error=True, files=["events"], where="--output")
        self.call("count", error=True, files=["events"], max_depth=2)
        self.assertFalse((self.root.parent / "created").exists())

    def test_profile_rejects_oversized_state_and_recovers(self):
        (self.root / "wide").write_text(json.dumps({"host" * 4096: {str(i): i for i in range(140)}}))
        self.assertIn("2 MiB", self.call("profile", error=True, files=["wide"]))
        self.assertEqual(self.call("profile", files=["wide"], max_depth=1)["field_count"], 1)

    def test_sigma(self):
        rules = ["rules/test.yml"]
        self.assertEqual(self.call("sigma_check", rules=rules)["compiled_rules"], 1)
        self.assertEqual(len(self.call("sigma_run", files=["events"], rules=rules)), 1)

    def test_scope_and_links(self):
        other = self.root.parent / "other"
        other.write_text('{"outside":1}')
        (self.root / "link").symlink_to(other)
        (self.root / "directory").symlink_to(self.root.parent)
        os.link(other, self.root / "hard")
        os.mkfifo(self.root / "fifo")
        for path in ("../other", str(other), "link", "directory/other", "hard", "fifo",
                     "rules", "-", "--output", "events\x00secret"):
            with self.subTest(path=path):
                self.call("scan", error=True, files=[path])
                self.call("profile", error=True, files=[path])
                self.call("sigma_check", error=True, rules=[path])

    def test_argument_validation(self):
        for args in ({}, {"files": []}, {"files": "events"}, {"files": [0]},
                     {"files": ["events"], "output": "created"}, {"files": ["events"], "input": "parquet"}):
            self.call("scan", error=True, **args)
        self.call("timeline", error=True, files=["events"], bucket="--output")
        self.call("scan", error=True, files=["events"], where="--output")
        self.assertFalse((self.root.parent / "created").exists())

    def test_output_is_bounded_and_child_reaped(self):
        (self.root / "large").write_text(('{"x":"' + 'a' * 8192 + '"}\n') * 300)
        self.assertIn("2 MiB", self.call("scan", error=True, files=["large"]))
        self.assertEqual(self.call("count", files=["large"]), [{"count": 300}])

    def test_projection_and_key_amplification(self):
        (self.root / "tiny").write_bytes(b"{}\n" * 15000)
        self.assertIn("2 MiB", self.call("scan", error=True, files=["tiny"], select="a" * 4096))
        (self.root / "array").write_text('{"ts":0,"x":["' + "a" * 1441792 + '"]}\n')
        fields = ",".join("x." + "0" * n for n in range(1, 65))
        self.assertIn("2 MiB", self.call("count", error=True, files=["array"], group_by=fields))
        self.assertEqual(self.call("count", files=["tiny"]), [{"count": 15000}])

    def test_scanner_inherits_resource_limits(self):
        server = runpy.run_path(str(SERVER))
        script = """
import json, resource, sys
kinds = [resource.RLIMIT_CORE, resource.RLIMIT_CPU]
if sys.platform.startswith("linux"):
    kinds.append(resource.RLIMIT_AS)
print(json.dumps([resource.getrlimit(kind) for kind in kinds]))
"""
        code, output = server["run_cli"]([sys.executable, "-I", "-c", script], [], 5, threading.Event())
        self.assertEqual(code, 0)
        limits = json.loads(output)
        self.assertEqual(limits[0], [0, 0])
        self.assertTrue(0 < limits[1][0] <= limits[1][1] <= 6)
        if sys.platform.startswith("linux"):
            self.assertTrue(0 < limits[2][0] <= limits[2][1] <= 512 * 1024 * 1024)

    def test_group_exit_race_preserves_error_and_reaps_real_child(self):
        server = runpy.run_path(str(SERVER))
        # Keep the child alive past the read limit so direct kill is required.
        script = "import os,time; os.write(1, b'x' * 2097153); time.sleep(20)"
        for error in (PermissionError(1, "denied"), ProcessLookupError(), OSError()):
            with self.subTest(error=error), mock.patch.object(os, "killpg", side_effect=error) as killpg:
                with self.assertRaisesRegex(server["ToolError"], "Report exceeds 2 MiB"):
                    server["run_cli"]([sys.executable, "-I", "-c", script], [], 5, threading.Event())
                pid = killpg.call_args.args[0]
                with self.assertRaises(ChildProcessError):
                    os.waitpid(pid, os.WNOHANG)
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)

    def test_cancellation_after_output_eof_reaps_child(self):
        server = runpy.run_path(str(SERVER))
        cancelled = threading.Event()
        script = "import os,time; os.close(1); os.close(2); time.sleep(2)"
        wait = subprocess.Popen.wait

        def cancel_after_poll(proc, timeout=None):
            try:
                return wait(proc, timeout=timeout)
            except subprocess.TimeoutExpired:
                # The child has closed both streams and survived a full exit poll.
                cancelled.set()
                raise

        with mock.patch.object(subprocess.Popen, "wait", cancel_after_poll), \
                mock.patch.object(os, "killpg", wraps=os.killpg) as killpg:
            with self.assertRaisesRegex(server["ToolError"], "Cancelled"):
                server["run_cli"]([sys.executable, "-I", "-c", script], [], 5, cancelled)
            with self.assertRaises(ChildProcessError):
                os.waitpid(killpg.call_args.args[0], os.WNOHANG)

    def test_cancellation_during_final_wait_skips_cleanup(self):
        server = runpy.run_path(str(SERVER))
        cancelled = threading.Event()
        wait = subprocess.Popen.wait

        def cancel_before_return(proc, timeout=None):
            status = wait(proc, timeout=timeout)
            cancelled.set()
            return status

        with mock.patch.object(subprocess.Popen, "wait", cancel_before_return), \
                mock.patch.object(os, "killpg") as killpg:
            with self.assertRaisesRegex(server["ToolError"], "Cancelled"):
                server["run_cli"]([sys.executable, "-I", "-c", "pass"], [], 5, cancelled)
            killpg.assert_not_called()

    def test_root_required(self):
        for args in ([], ["--root", "/"]):
            result = subprocess.run([sys.executable, "-I", SERVER, *args], input=b"", capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
