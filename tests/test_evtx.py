"""Black-box checks for the native decoder, including syntax and integrity failures."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib

from test_cli import ROOT, CLI, events, run_cli


SHORT = Path(os.environ.get("BLOODLOG_TEST_EVTX", ROOT / ".local/example.evtx"))
BIG = Path(os.environ.get("BLOODLOG_TEST_BIG_EVTX", ROOT / ".local/v02/security_big_sample.evtx"))
SHORT_DIGEST = "50c87926d2dfed9776906ffbcc77e61577940910a71fb1c1871860a4e2213456"
BIG_DIGEST = "b3f8498d8a99740f7381518fd332cbb67c0bfed0a5b4320d407e485b3ee682fb"
CHUNK = 65536
HEADER = 4096


def empty_log():
    header = bytearray(HEADER)
    struct.pack_into("<8sQQQIHHHH", header, 0, b"ElfFile\0", 0, 0, 1, 128, 1, 3, HEADER, 1)
    struct.pack_into("<I", header, 124, zlib.crc32(header[:120]))
    tail = bytearray(CHUNK)
    struct.pack_into("<8sQqqqIIII", tail, 0, b"ElfChnk\0", 1, -1, -1, -1, 128, 0, 512, 0xffffffff)
    struct.pack_into("<II", tail, 120, 1, zlib.crc32(tail[:120] + tail[128:512]))
    return header + tail


class Evtx(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.path = self.work / "input file.evtx"

    @unittest.skipUnless(SHORT.is_file(), "supply the pinned short EVTX sample")
    def test_profile_matches_decoded_rows(self):
        decoded = run_cli("scan", SHORT).stdout
        expected = run_cli("profile", "-f", "json", data=decoded).stdout
        for jobs in (1, 4):
            proc = run_cli("profile", "-f", "json", "-j", jobs, "--stats", SHORT)
            self.assertEqual(proc.stdout, expected)
            stats = json.loads(proc.stderr)
            self.assertEqual(stats["native_evtx_files"], 1)
            self.assertEqual(stats["rows_profiled"], len(decoded.splitlines()))

    def test_strict_empty_sentinel_and_corruption(self):
        data = empty_log()
        self.path.write_bytes(data)
        self.assertEqual(events("count", self.path), [{"count": 0}])
        for offset in (0, 124, HEADER + 8, HEADER + 124, HEADER + 300, HEADER + 2051, len(data) - 1):
            with self.subTest(offset=offset):
                bad = data.copy()
                bad[offset] ^= 1
                self.path.write_bytes(bad)
                proc = run_cli("count", "--skip-invalid", self.path, expect=2)
                self.assertIn(b"EVTX", proc.stderr)
                self.assertFalse(proc.stdout)
        for prefix in (data[:-1], data[:HEADER], data[:128], data + data[HEADER:]):
            self.path.write_bytes(prefix)
            run_cli("count", self.path, expect=2)
        run_cli("count", "-i", "evtx", "-", expect=2)
        run_cli("count", self.work / "missing.evtx", expect=2)

    def test_module_loading_without_python(self):
        bundle = self.work / "standalone"
        build = bundle / "build"
        build.mkdir(parents=True)
        launcher = bundle / "bloodlog"
        shutil.copy2(CLI, launcher)
        shutil.copy2(ROOT / "build/bloodlog", build)
        self.path.write_bytes(empty_log())
        missing = subprocess.run([launcher, self.path], capture_output=True, timeout=15)
        self.assertEqual(missing.returncode, 2)
        self.assertIn(b"make evtx", missing.stderr)
        shutil.copy2(ROOT / "build/libbloodlog_evtx", build)
        # No .venv, adapter scripts or project files exist in this bundle.
        response = subprocess.run([launcher, "count", "--stats", self.path], capture_output=True,
                                  cwd=self.work, timeout=15, check=True)
        self.assertEqual(json.loads(response.stdout), {"count": 0})
        stats = json.loads(response.stderr)
        self.assertEqual((stats["adapter_files"], stats["native_evtx_files"]), (0, 1))

    @unittest.skipUnless(SHORT.is_file(), "supply the pinned Security_short_selected.evtx")
    def test_records_sources_and_data_crc(self):
        data = SHORT.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), SHORT_DIGEST)
        self.path.write_bytes(data)
        baseline = None
        for jobs in (1, 4):
            proc = run_cli("--with-source", "--stats", "-j", jobs, self.path, SHORT)
            parsed = [json.loads(line) for line in proc.stdout.splitlines()]
            self.assertEqual([x["event"]["EventID"] for x in parsed], [5152, 4611, 4776, 4625, 5152, 5157, 4673] * 2)
            for i, record in enumerate(parsed):
                self.assertEqual(record["source"], {"path": str(SHORT if i >= 7 else self.path),
                                                     "record": i % 7 + 1, "row": i + 1})
                self.assertIn("Event", record["event"])
                self.assertEqual(record["event"]["logsource"]["service"], "security")
            stats = json.loads(proc.stderr)
            self.assertEqual((stats["native_evtx_files"], stats["evtx_worker_limit"]), (2, jobs))
            if baseline is not None:
                self.assertEqual(proc.stdout, baseline)
            baseline = proc.stdout
        damaged = bytearray(data)
        damaged[HEADER + 550] ^= 1
        self.path.write_bytes(damaged)
        dest = self.work / "do not publish.jsonl"
        proc = run_cli("--skip-invalid", "-o", dest, SHORT, self.path, expect=2)
        self.assertIn(b"CRC32", proc.stderr)
        self.assertFalse(dest.exists())

    @unittest.skipUnless(BIG.is_file(), "supply the pinned security_big_sample.evtx")
    def test_original_large_file_parallel_and_early_abort(self):
        with BIG.open("rb") as f:
            self.assertEqual(hashlib.file_digest(f, "sha256").hexdigest(), BIG_DIGEST)
        samples = []
        for jobs in (1, 4):
            found = run_cli("-j", jobs, "--stats", "--group-by", "EventID", BIG)
            samples.append(found.stdout)
            hist = Counter({x["group"]["EventID"]: x["count"] for x in map(json.loads, found.stdout.splitlines())})
            self.assertEqual((len(hist), sum(hist.values()), hist[5156]), (36, 62031, 22517))
            self.assertGreater(json.loads(found.stderr)["batches"], 10)
        self.assertEqual(*samples)
        # A downstream failure must not hang waiting on a blocked decoder.
        result = run_cli("--group-by", "EventID", "--max-keys", 1, BIG, expect=2)
        self.assertIn(b"group limit", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
