"""Black-box MCP tests using the real server, CLI and OS file descriptors."""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest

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

    def test_handshake_and_catalog(self):
        self.assertEqual(self.init["result"]["protocolVersion"], "2025-11-25")
        tools = self.request("tools/list", {})["result"]["tools"]
        self.assertEqual({t["name"] for t in tools}, {"bloodlog_" + s for s in
                         ("scan", "count", "query", "timeline", "sigma_check", "sigma_run", "tree")})
        self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in tools))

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

    def test_root_required(self):
        for args in ([], ["--root", "/"]):
            result = subprocess.run([sys.executable, "-I", SERVER, *args], input=b"", capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
