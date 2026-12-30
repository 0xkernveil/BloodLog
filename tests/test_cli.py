"""Black-box checks against the release executable and independent oracles."""
import collections
import csv
import datetime as dt
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "bloodlog"


def run_cli(*args, data=b"", expect=0):
    if isinstance(data, str):
        data = data.encode()
    result = subprocess.run([CLI, *map(str, args)], input=data, capture_output=True, timeout=30)
    if result.returncode != expect:
        raise AssertionError((args, result.returncode, result.stderr[:1000], result.stdout[:100]))
    return result


def events(*args, **kwargs):
    return [json.loads(line) for line in run_cli(*args, **kwargs).stdout.splitlines()]


def ndjson(rows):
    return "\n".join(json.dumps(row, ensure_ascii=False) for row in rows)


class Queries(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)

    def test_otlp_auto_preserves_ndjson_with_resource_logs(self):
        for resources in ([], [{"scopeLogs": [{"logRecords": [{}]}]}]):
            row = {"resourceLogs": resources, "event": "login"}
            data = (json.dumps(row, separators=(",", ":")) + "\n") * 2
            self.assertEqual(events("count", data=data), [{"count": 2}])
            self.assertEqual(events("scan", data=data), [row, row])
            envelope = json.dumps({"resourceLogs": resources})
            self.assertEqual(events("count", data=envelope), [{"count": len(resources)}])

    def test_auto_waits_for_otlp_or_event_suffix(self):
        import selectors
        prefix = b'{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"early"}}]}]}]'
        for suffix in (b'}', b',"event":"login"}'):
            with subprocess.Popen([CLI, "scan"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as proc:
                try:
                    proc.stdin.write(prefix)
                    proc.stdin.flush()
                    with selectors.DefaultSelector() as selector:
                        selector.register(proc.stdout, selectors.EVENT_READ)
                        self.assertFalse(selector.select(timeout=0.2), "classified an unfinished object")
                        proc.stdin.write(suffix + b"\n")
                        proc.stdin.flush()
                        self.assertTrue(selector.select(timeout=4), "blocked on EOF")
                    row = json.loads(proc.stdout.readline())
                    if suffix == b'}':
                        self.assertEqual(row["body"], "early")
                    else:
                        self.assertEqual(row, json.loads(prefix + suffix))
                    out, err = proc.communicate(timeout=5)
                    self.assertEqual((proc.returncode, out, err), (0, b"", b""))
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_otlp_explicit_nanosecond_fields(self):
        for field in ("timeUnixNano", "observedTimeUnixNano"):
            with self.subTest(field=field):
                data = json.dumps({"resourceLogs": [{"scopeLogs": [{"logRecords": [{field: "1000000000"}]}]}]})
                args = ("count", "--time", field)
                self.assertEqual(events(*args, "--since", "2000-01-01", data=data), [{"count": 0}])
                self.assertEqual(events(*args, "--since", "1970-01-01T00:00:01Z",
                                        "--until", "1970-01-01T00:00:02Z", data=data), [{"count": 1}])

    def test_otlp_compact_scalars(self):
        args = ("count", "-i", "otlp", "--skip-invalid")
        prefix = '{"resourceLogs":[{"scopeLogs":[{"logRecords":['
        suffix = ']}]}]}'
        for records in ("null,{}", "{},null", "true,{}", "{},-2.5e+3"):
            with self.subTest(records=records):
                result = run_cli(*args, data=prefix + records + suffix)
                self.assertEqual(json.loads(result.stdout), {"count": 1})
                self.assertEqual(json.loads(result.stderr)["invalid"], 1)
        data = '{"resourceLogs":[{"unknown":42,"scopeLogs":[{"flag":false,"logRecords":[{}],"end":true}]}],"n":0}'
        self.assertEqual(events(*args, data=data), [{"count": 1}])
        for bad in ("nul", "falsex", "2e", "01"):
            run_cli(*args, data=prefix + bad + ",{}" + suffix, expect=2)

    def test_explicit_otlp_before_envelope_closes(self):
        import selectors
        with subprocess.Popen([CLI, "scan", "-i", "otlp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                proc.stdin.write(b'{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"stringValue":"early"}}')
                proc.stdin.flush()
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    self.assertTrue(selector.select(timeout=4), "blocked on the rest of the OTLP envelope")
                self.assertEqual(json.loads(proc.stdout.readline())["body"], "early")
                out, err = proc.communicate(b']}]}]}', timeout=5)
                self.assertEqual((proc.returncode, out, err), (0, b"", b""))
            finally:
                if proc.poll() is None:
                    proc.kill()

    def test_otlp_pipeline(self):
        attrs = [{"key": "service.name", "value": {"stringValue": "demo"}}]
        nested = {"kvlistValue": {"values": [{"key": "roles", "value": {
            "arrayValue": {"values": [{"stringValue": "admin"}, {"intValue": "9007199254740993"}]}}}]}}
        records = [{"timeUnixNano": str(1700000000000000001 + i), "severityText": "WARN",
                    "severityNumber": 13, "flags": 1, "body": {"stringValue": "failure"},
                    "traceId": "AB" * 16, "spanId": "cd" * 8, "attributes": [{"key": "who", "value": nested}]}
                   for i in range(3)]
        records[-1]["observedTimeUnixNano"] = records[-1].pop("timeUnixNano")
        envelope = {"resourceLogs": [{"resource": {"attributes": attrs}, "scopeLogs": [
            {"scope": {"name": "auth", "version": "1", "attributes": attrs}, "logRecords": records}]}]}
        data = json.dumps(envelope, indent=2)
        result = events("scan", data=data)
        self.assertEqual(len(result), 3)
        self.assertEqual(result, events("scan", "--format", "otlp", data=data))
        self.assertEqual(result[0]["traceId"], "ab" * 16)
        self.assertEqual(result[0]["attributes"]["who"]["roles"], ["admin", 9007199254740993])
        self.assertEqual(result[0]["scope"]["attributes"], {"service.name": "demo"})
        self.assertEqual(result[2]["timestamp"], "2023-11-14T22:13:20.000000003Z")
        self.assertEqual(events("count", "-w", "resource.attributes.service.name=demo", "--since",
                                "1700000000000000002", data=data), [{"count": 2}])
        self.assertEqual(events("query", "select count(distinct traceId) from logs", data=data),
                         [{"count_distinct": 1}])
        self.assertEqual(events("timeline", "--bucket", "1m", "-f", "ndjson", data=data)[0]["count"], 3)
        self.assertEqual(json.loads(run_cli("profile", "-f", "json", data=data).stdout)["events"], 3)
        self.assertTrue(events("correlate", "--by", "traceId", "--within", "1s", "--threshold", 3, data=data))
        base = self.root / "base.yml"
        window = self.root / "window.yml"
        root = ROOT / "examples/correlation"
        base.write_text((root / "auth.yml").read_text().replace("event:", "body:"))
        window.write_text((root / "count.yml").read_text().replace("[host, user]", "[traceId]"))
        cmd = ("sigma", "-r", base)
        self.assertEqual(len(events(*cmd, data=data)), 3)
        self.assertEqual(events(*cmd, data=data), events(*cmd, "--sigma-mode", "linear", data=data))
        self.assertTrue(events(*cmd, "--correlation", window, data=data))

    def test_otlp_framing_and_recovery(self):
        prefix = '{"resourceLogs":[{"scopeLogs":[{"logRecords":['
        suffix = ']}]}]}'
        data = prefix + '{"body":{"intValue":"bad"}},{"body":{"intValue":"3"}}' + suffix
        skipped = run_cli("scan", "-i", "otlp", "--skip-invalid", data=data)
        self.assertEqual(json.loads(skipped.stdout)["body"], 3)
        self.assertEqual(json.loads(skipped.stderr)["invalid"], 1)
        for bad in (data, prefix, prefix + '{},' + suffix, '{"resourceLogs":{}}',
                    prefix + '{"body":{"stringValue":"' + 'x' * (8 << 20) + '"}}' + suffix):
            run_cli("count", "-i", "otlp", data=bad, expect=2)
        path = self.root / "large.otlp"
        row = json.dumps({"body": {"stringValue": "x" * 65536}})
        path.write_text(prefix + ",".join([row] * 140) + suffix)
        self.assertEqual(events("count", path), [{"count": 140}])
        self.assertEqual(events("count", "-i", "otlp", data=(prefix + '{}' + suffix + '\n') * 3),
                         [{"count": 3}])

    def test_profile_null_filters_inspect_the_field(self):
        data = '{}\n{"v":null}\n{"v":[]}\n{"v":[null]}\n{"v":[null,1]}'
        for op, types in [("=", {"null": 1}), ("!=", {"array": 3})]:
            with self.subTest(op=op):
                row, = events("profile", "-f", "ndjson", "-w", f"v {op} null", data=data)
                self.assertEqual(row["types"], types)
                self.assertEqual(row["missing"], 0)

    def test_sigma_explicit_null_and_large_integer_filters(self):
        rules = self.root / "fields.yml"
        rules.write_text("""title: Explicit null
logsource: {}
detection:
  selection:
    v: null
  condition: selection
---
title: Large integer
logsource: {}
detection:
  selection:
    id|gt: '18446744073709551616'
  condition: selection
""")
        data = '{}\n{"v":[null]}\n{"v":null}\n{"id":18446744073709551616}\n{"id":18446744073709551617}'
        for mode in ("linear", "auto"):
            with self.subTest(mode=mode):
                rows = events("sigma", "-r", rules, "--sigma-mode", mode, "--with-source", data=data)
                self.assertEqual([r["source"]["row"] for r in rows], [3, 5])

    def test_tree_ignores_failed_boolean_exec(self):
        data = ndjson([{"type": "SYSCALL", "syscall": 59, "pid": 2, "ppid": 0, "success": ok}
                       for ok in (False, True)])
        self.assertEqual([r["node"] for r in events("tree", data=data)], [2])

    def test_profile_wire_types_presence_and_exact_tokens(self):
        tokens = ['"1"', r'"\u0031"', '1', '1.0', '1.00', '1E0', '-0', '18446744073709551616',
                  'true', 'false', 'null', '[1,2]', '{}']
        data = "\n".join('{"value":' + token + '}' for token in tokens) + "\n{}"
        proc = run_cli("profile", "-f", "json", "--top-values", 10, "--stats", "-", data=data)
        report = json.loads(proc.stdout)
        self.assertEqual((report["events"], report["field_count"], report["fields_truncated"]), (14, 1, False))
        field, = report["fields"]
        self.assertEqual((field["field"], field["present"], field["missing"], field["null"]), ("value", 13, 1, 1))
        self.assertEqual(field["types"], {"string": 2, "int": 3, "float": 3, "bool": 2,
                                          "null": 1, "array": 1, "object": 1})
        self.assertEqual((field["distinct_count"], field["distinct_truncated"], field["oversized_values"]),
                         (9, False, 0))
        self.assertEqual(field["top_values"][0], {"value": "1", "count": 2})
        for token in tokens[2:10]:
            self.assertIn(('{"value":' + token + ',"count":1}').encode(), proc.stdout)
        stats = json.loads(proc.stderr)
        self.assertEqual((stats["rows_profiled"], stats["matched"], stats["emitted"]), (14, 14, 1))

    def test_profile_nested_paths_duplicate_keys_and_formats(self):
        data = (r'{"user":{"old":7},"user":{"name":"first","\u006eame":null},"user.name":false,'
                r'"a":{"b":{"c":{"d":{"e":1}}}},"tags":[{"x":8}],"x\\y":"a\nb"}' + "\n" +
                r'{"user":{"name":"sam"},"tags":null}')
        report = json.loads(run_cli("profile", "-f", "json", data=data).stdout)
        self.assertEqual(report["fields"], events("profile", "-f", "ndjson", data=data))
        fields = {f["field"]: f for f in report["fields"]}
        self.assertEqual(list(fields), ["a", "a.b", "a.b.c", "a.b.c.d", "tags", "user", "user.name",
                                        r"user\.name", r"x\\y"])
        self.assertEqual(fields["user.name"]["types"], {"null": 1, "string": 1})
        self.assertEqual(fields["user.name"]["top_values"], [{"value": "sam", "count": 1}])
        self.assertEqual(fields["tags"]["top_values"], [])
        self.assertEqual(fields["tags"]["types"], {"array": 1, "null": 1})
        self.assertEqual(fields["a.b.c.d"]["missing"], 1)
        self.assertEqual(fields["a.b.c.d"]["types"], {"object": 1})
        self.assertEqual(len(events("profile", "--max-depth", 1, "-f", "ndjson", data=data)), 5)
        self.assertIn("a.b.c.d.e", [f["field"] for f in events("profile", "--max-depth", 5, "-f", "ndjson",
                                                                data=data)])
        text = run_cli("profile", data=data).stdout
        self.assertEqual(text, run_cli("profile", "-f", "text", data=data).stdout)
        self.assertEqual(len(text.splitlines()), len(fields) + 2)
        self.assertIn(b"50.0%", text)
        self.assertIn(b'"a\\nb" (1)', text)
        self.assertIn(b"TOP VALUES", text)

    def test_profile_deterministic_parallel_reduction_with_eviction(self):
        rng = random.Random(37)
        rows = [{"host": f"host-{rng.randrange(300):03}", "service": "auth" if i % 7 else "search",
                 "http": {"status": rng.choice([200, 201, 202, 503])}, "bytes": rng.randrange(2000)}
                for i in range(23000)]
        paths = [self.root / name for name in ("first.ndjson", "last.ndjson")]
        paths[0].write_text(ndjson(rows[:21000]))
        paths[1].write_text(ndjson(rows[21000:]))
        matched = [r for r in rows if r["service"] == "auth"]
        counts = collections.Counter(r["host"] for r in matched)
        kept = sorted(counts)[:47]
        expected = [{"value": host, "count": counts[host]}
                    for host in sorted(kept, key=lambda h: (-counts[h], h))[:7]]
        args = ["profile", "-w", "service=auth", "--max-distinct", 47, "--top-values", 7, "--stats"]
        for fmt in ("json", "ndjson", "text"):
            one, four = [run_cli(*args, "-j", jobs, "-f", fmt, *paths) for jobs in (1, 4)]
            self.assertEqual(one.stdout, four.stdout)
            stats = json.loads(four.stderr)
            self.assertEqual((stats["max_partitions"], stats["rows_profiled"]), (4, len(matched)))
            self.assertGreater(stats["batches"], 2)
            if fmt == "json":
                fields = {f["field"]: f for f in json.loads(one.stdout)["fields"]}
                self.assertEqual(fields["host"]["top_values"], expected)
                self.assertEqual(fields["host"]["distinct_count"], 47)
                self.assertTrue(fields["host"]["distinct_truncated"])
                self.assertFalse(fields["http.status"]["distinct_truncated"])
                self.assertEqual(fields["http.status"]["types"], {"int": len(matched)})

    def test_profile_value_limits_and_ties(self):
        values = ["z", "z", "z", "a", "b", "b", "a", "é", "日", "日"]
        data = ndjson([{"host": v} for v in values])
        args = ["profile", "-f", "ndjson", "--max-value-bytes", 2]
        field, = events(*args, "--max-distinct", 2, data=data)
        self.assertEqual(field["top_values"], [{"value": "a", "count": 2}, {"value": "b", "count": 2}])
        self.assertEqual((field["distinct_count"], field["distinct_truncated"], field["oversized_values"]),
                         (2, True, 2))
        self.assertEqual(field["types"], {"string": len(values)})
        field, = events(*args, "--top-values", 1, data=data)
        self.assertEqual(field["top_values"], [{"value": "z", "count": 3}])
        self.assertEqual((field["distinct_count"], field["distinct_truncated"]), (4, True))
        field, = events(*args, "--max-distinct", 1, data='{"host":"é"}\n{"host":"é"}')
        self.assertFalse(field["distinct_truncated"])
        self.assertEqual(field["top_values"], [{"value": "é", "count": 2}])

    def test_profile_input_filters_stats_and_atomic_output(self):
        data = (b'{"service":"other"}\n{"service":"auth","at":9}\n{"service":"auth","at":10}\n'
                b'{"service":"auth","at":11}\n{"service":"auth","at":12}\n'
                b'{"service":"auth","at":"bad"}\ninvalid\n')
        args = ["profile", "-f", "json", "--time", "at", "--since", 10, "--until", 12, "-w", "service=auth"]
        path = self.root / "fields.json"
        failed = run_cli(*args, "-o", path, data=data, expect=2)
        self.assertIn(b"event time", failed.stderr)
        self.assertFalse(path.exists())
        self.assertFalse(run_cli("profile", "-f", "json", data=b"{}\nbad", expect=2).stdout)
        result = run_cli(*args, "--skip-invalid", "--stats", "-o", path, data=data)
        self.assertFalse(result.stdout)
        stats = json.loads(result.stderr)
        self.assertEqual((stats["rows"], stats["invalid"], stats["rows_profiled"], stats["field_count"]),
                         (7, 2, 2, 2))
        original = path.read_bytes()
        report = json.loads(original)
        self.assertEqual(report["events"], 2)
        fields = {f["field"]: f for f in report["fields"]}
        self.assertEqual(fields["at"]["top_values"], [{"value": 10, "count": 1}, {"value": 11, "count": 1}])
        run_cli("profile", "-o", path, expect=2)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(list(self.root.iterdir()), [path])

    def test_profile_empty_invalid_and_fail_closed_limits(self):
        args = ["profile", "-f", "json"]
        empty = {"events": 0, "field_count": 0, "fields_truncated": False, "fields": []}
        self.assertEqual(json.loads(run_cli(*args).stdout), empty)
        self.assertEqual(json.loads(run_cli(*args, "-w", "host exists", data="{}").stdout), empty)
        self.assertEqual(events("profile", "-f", "ndjson"), [])
        self.assertEqual(json.loads(run_cli(*args, data="{}\n{}").stdout), dict(empty, events=2))
        for flag, limit in [("--max-depth", 16), ("--max-fields", 16384), ("--max-value-bytes", 65536),
                            ("--max-distinct", 100000), ("--top-values", 100)]:
            for bad in (0, -1, "abc", limit + 1):
                run_cli(*args, flag, bad, expect=2)
            run_cli(*args, flag, limit, flag, limit, expect=2)
            run_cli("scan", flag, 1, expect=2)
        for opts in (["--select", "x"], ["--bucket", "1m"], ["--limit", 1], ["--top", 1],
                     ["--max-keys", 1], ["--with-source"], ["--group-by", "host"], ["--count"], ["-f", "html"]):
            run_cli("profile", *opts, expect=2)
        left, right = self.root / "left", self.root / "right"
        left.write_text('{"host":"a"}')
        right.write_text('{"http":{"status":200}}')
        for opts, reason in [(["--max-fields", 2], b"--max-fields"), (["--max-buffer-bytes", 100], b"--max-buffer")]:
            dest = self.root / "report"
            proc = run_cli(*args, *opts, "--skip-invalid", "-o", dest, left, right, expect=2)
            self.assertIn(reason, proc.stderr)
            self.assertFalse(dest.exists())
        self.assertIn(b"--max-fields", run_cli(*args, "--max-fields", 1, right, expect=2).stderr)

    def test_profile_streams_wide_schema_through_writer(self):
        data = json.dumps({f"field{i:04}": i for i in reversed(range(1024))})
        proc = run_cli("profile", "-f", "json", "--stats", data=data)
        self.assertGreater(len(proc.stdout), 65536)
        fields = json.loads(proc.stdout)["fields"]
        self.assertEqual([f["field"] for f in fields], sorted(json.loads(data)))
        self.assertEqual(fields, events("profile", "-f", "ndjson", data=data))
        self.assertEqual(json.loads(proc.stderr)["emitted"], 1024)

    def test_profile_native_readers(self):
        audit = "node=edge type=SYSCALL msg=audit(1710000000.017:123): pid=27\n" \
                "node=edge type=EOE msg=audit(1710000000.017:123):"
        for kind, data, name, value in [
                ("ndjson", '{"host":"edge"}', "host", "edge"),
                ("json", '[\n{"host": "edge"}\n]', "host", "edge"),
                ("csv", 'host,bytes\nedge,002\n', "bytes", "002"),
                ("raw", "  ready  \n", "message", "  ready  "),
                ("syslog", "<34>Oct  9 10:11:12 edge service[123]: ready", "priority", 34),
                ("auditd", audit, "audit_end", "eoe")]:
            with self.subTest(kind=kind):
                result = json.loads(run_cli("profile", "-f", "json", "-i", kind, "-", data=data).stdout)
                self.assertEqual(result["events"], 1)
                fields = {f["field"]: f for f in result["fields"]}
                self.assertEqual(fields[name]["top_values"], [{"value": value, "count": 1}])
        lines = run_cli("profile", "-i", "auditd", "--audit-mode", "line", "-f", "json", data=audit)
        self.assertEqual(json.loads(lines.stdout)["events"], 2)

    @unittest.skipUnless((ROOT / ".venv/bin/python").exists(), "optional readers are not installed")
    def test_parquet_export_structure(self):
        if __package__:
            from .parquet_check import validate
        else:
            from parquet_check import validate
        rows = [{"z": i, "b": i % 2 == 0, "a": None if i % 3 else "hello"} for i in range(5000)]
        result = []
        for threads in (1, 4):
            path = self.root / f"{threads}.pq"
            run_cli("export-parquet", "-j", threads, "-o", path, "--row-group-rows", 2000, data=ndjson(rows))
            self.assertEqual(validate(path.read_bytes()), (["a", "b", "z"], [2000, 2000, 1000]))
            result.append(path.read_bytes())
            self.assertEqual(events("count", "--parquet-mode", "native", "-w", "z>=3000", path), [{"count": 2000}])
        self.assertEqual(*result)
        damaged = bytearray(result[0])
        damaged[100] ^= 1
        for bad in (damaged, damaged[:-1], damaged[:-8] + b"bad!PAR1"):
            with self.assertRaises(ValueError):
                validate(bad)

    def test_parquet_tight_buffer_across_files(self):
        if __package__:
            from .parquet_check import validate
        else:
            from parquet_check import validate
        row = '{"v":"1234567890"}\n'
        one, a, b = [self.root / name for name in ("one", "a", "b")]
        one.write_text(row * 2)
        a.write_text(row)
        b.write_text(row)
        args = ("export-parquet", "--row-group-rows", 1, "--max-buffer-bytes", 32, "-j", 1)
        outputs = []
        for sources in ((one,), (a, b)):
            path = self.root / f"{len(sources)}.pq"
            run_cli(*args, "-o", path, *sources)
            outputs.append(path.read_bytes())
            self.assertEqual(validate(outputs[-1]), (["v"], [1, 1]))
        self.assertEqual(*outputs)
        # Exercise byte-based group closure and multiple worker resumptions.
        one.write_text(row * 1200)
        for jobs in (1, 4):
            path = self.root / f"projected-{jobs}.pq"
            result = run_cli("export-parquet", "-s", "v", "--max-buffer-bytes", 32,
                             "--stats", "-j", jobs, "-o", path, one)
            self.assertEqual(validate(path.read_bytes()), (["v"], [1] * 1200))
            stats = json.loads(result.stderr)
            self.assertEqual((stats["rows"], stats["matched"], stats["emitted"]), (1200, 1200, 1200))
        too_big = self.root / "large.pq"
        large = row.replace("1234567890", "x" * 32)
        run_cli(*args, "-o", too_big, data=large, expect=2)
        self.assertFalse(too_big.exists())
        run_cli(*args, "-o", too_big, "--limit", 1, data=row + large)
        self.assertEqual(validate(too_big.read_bytes()), (["v"], [1]))

    def test_parquet_export_roundtrip(self):
        try:
            import pyarrow.parquet as pq
        except ImportError:
            self.skipTest("PyArrow unavailable")
        path = self.root / "rows.parquet"
        rows = [{"s": "é\n", "a": 2**63 - 1, "b": True, "f": 1.25, "obj": {"a": 1}},
                {"s": "", "a": -(2**63), "b": False, "f": -0.5, "obj": [1]},
                {"s": None, "a": None, "f": None, "obj": None}]
        run_cli("export-parquet", "-o", path, "--row-group-rows", 2, data=ndjson(rows))
        table = pq.read_table(path)
        self.assertEqual([str(table.schema.field(k).type) for k in ("a", "b", "f", "s")],
                         ["int64", "bool", "double", "string"])
        result = table.to_pylist()
        for row in result:
            if row["obj"] is not None:
                row["obj"] = json.loads(row["obj"])
        rows[-1]["b"] = None
        self.assertEqual(result, rows)
        try:
            import duckdb
        except ImportError:
            return
        self.assertEqual(duckdb.read_parquet(str(path)).select("a,b,f,s").fetchall(),
                         [tuple(r[k] for k in "abfs") for r in rows])

    def test_parquet_export_atomic_errors(self):
        path = self.root / "rows.pq"
        for data in ("", "{}", '{"a":1}\n{"b":2}', '{"a":1}\n{"a":"oops"}',
                     '{"a":1,"a":2}', '{"f":2e999}', '{"a":1}\n{'):
            run_cli("export-parquet", "--row-group-rows", 1, "-o", path, data=data, expect=2)
            self.assertFalse(path.exists())
        run_cli("export-parquet", "-o", path, "--select", "a", "--limit", 1, data='{"a":1}\n{"b":2}')
        original = path.read_bytes()
        run_cli("export-parquet", "-o", path, data='{"a":3}', expect=2)
        self.assertEqual(original, path.read_bytes())

    def test_profile_parquet_row_parity(self):
        try:
            import pyarrow as pa
            import pyarrow.parquet as pq
        except ImportError:
            self.skipTest("PyArrow required for Parquet")
        rows = [{"host": f"h{i % 3}", "http": {"status": 200 + i % 2}, "latency_ms": i / 2,
                 "bytes": None if i % 4 == 0 else i} for i in range(1100)]
        path = self.root / "service.parquet"
        pq.write_table(pa.Table.from_pylist(rows), path, row_group_size=100)
        args = ["profile", "-f", "json", "-w", "http.status=200", "--stats"]
        decoded = run_cli(*args, path)
        self.assertEqual(json.loads(decoded.stderr)["adapter_files"], 1)
        self.assertEqual(decoded.stdout, run_cli(*args, data=ndjson(rows)).stdout)
        run_cli(*args, "--parquet-mode", "native", path, expect=2)

    def test_timeline_utc_sorted_groups_and_formats(self):
        data = ndjson([{"ts": "1970-01-01T01:05:00+01:00", "h": "z"},
                       {"ts": 299.99, "h": "a"}, {"ts": 0, "h": "a"},
                       {"ts": "1970-01-01T00:00:00Z"}, {"skip": True}])
        args = ["timeline", "--bucket", "5m", "--group-by", "h", "--where", "not skip exists"]
        expected = [
            {"bucket_start": "1970-01-01T00:00:00Z", "count": 3,
             "groups": [{"group": {"h": "a"}, "count": 2}, {"group": {"h": None}, "count": 1}]},
            {"bucket_start": "1970-01-01T00:05:00Z", "count": 1, "groups": [{"group": {"h": "z"}, "count": 1}]}]
        self.assertEqual(events(*args, "-f", "ndjson", data=data), expected)
        self.assertEqual(json.loads(run_cli(*args, "-f", "json", data=data).stdout), expected)
        lines = run_cli(*args, data=data).stdout.decode().splitlines()
        self.assertEqual([line.count("#") for line in lines], [40, 14])

    def test_timeline_epoch_units_and_limits(self):
        rows = ndjson([{"t": 1700000000 * scale} for scale in [1, 1000, 1000000, 1000000000]])
        for size, seconds in zip(["1m", "5m", "15m", "1h", "1d"], [60, 300, 900, 3600, 86400]):
            args = ["timeline", "--bucket", size, "--time", "t", "-f", "json"]
            start = dt.datetime.fromtimestamp(1700000000 // seconds * seconds, dt.timezone.utc)
            self.assertEqual(json.loads(run_cli(*args, data=rows).stdout),
                             [{"bucket_start": start.strftime("%Y-%m-%dT%H:%M:%SZ"), "count": 4}])
        self.assertEqual(json.loads(run_cli(*args).stdout), [])
        self.assertIn(b"event time", run_cli(*args, data="{}", expect=2).stderr)
        skipped = run_cli(*args, "--skip-invalid", data="{}")
        self.assertEqual(json.loads(skipped.stderr)["invalid"], 1)
        self.assertIn(b"group limit", run_cli(*args, "--max-keys", 1, data=rows+'\n{"t":0}', expect=2).stderr)
        for opts in [[], ["--bucket", "2m"], ["--bucket", "1m", "--top", "2"]]:
            run_cli("timeline", *opts, expect=2)

    def test_nested_keys_preserve_numeric_tokens_and_canonicalize_objects(self):
        for left, right in [("9007199254740992.0", "9007199254740993.0"),
                            ("18446744073709551614", "18446744073709551615"),
                            ("-9223372036854775808", "-9223372036854775807"),
                            ("1.0", "1.00")]:
            for template in ('[N]', '{"key":{"n":N,"s":"a"}}', '[{"n":N,"s":"a"}]'):
                with self.subTest(template=template, left=left):
                    a, b = [template.replace("N", n) for n in (left, right)]
                    reordered = a.replace('"n":' + left + ',"s":"a"', r'"\u0073":"\u0061","n":' + left)
                    data = "\n".join('{"ts":0,"x":' + v + '}' for v in (a, b, reordered))
                    self.assertEqual(events("query", "select count(distinct x) from logs", data=data),
                                     [{"count_distinct": 2}])
                    result = run_cli("timeline", "--bucket", "1m", "--group-by", "x", "-f", "json", data=data)
                    self.assertIn(a.encode(), result.stdout)
                    self.assertIn(b.encode(), result.stdout)
                    groups = json.loads(result.stdout, parse_float=str, parse_int=str)[0]["groups"]
                    self.assertEqual({json.dumps(g["group"]["x"], sort_keys=True): g["count"] for g in groups},
                                     {json.dumps(json.loads(v, parse_float=str, parse_int=str), sort_keys=True): n
                                      for v, n in [(a, "2"), (b, "1")]})

    def test_expansion_budgets_and_child_peak_rss(self):
        # A fresh interpreter reports only this scanner's peak, even when
        # previous tests have run memory-intensive readers or compilers.
        measure = """
import resource, subprocess, sys
p = subprocess.run(sys.argv[1:], stdout=subprocess.DEVNULL, timeout=5)
rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
print(rss if sys.platform == 'darwin' else rss * 1024)
sys.exit(p.returncode)
"""
        small = self.root / "empty.ndjson"
        small.write_bytes(b"{}\n" * 15000)
        big = self.root / "array.ndjson"
        big.write_text('{"ts":0,"x":["' + "a" * 1441792 + '"]}\n')
        wide = self.root / "shared-prefix.ndjson"
        wide.write_text(json.dumps({"a" * 131072: {f"field{i}": i for i in range(128)}}))
        paths = ",".join("x." + "0" * n for n in range(1, 65))
        for args, path, diagnostic in [
                (["profile"], wide, b"profile byte limit"),
                (["scan", "--select", "a" * 4096], small, b"event output"),
                (["scan", "--select", paths], big, b"event output"),
                (["count", "--group-by", paths], big, b"group limit"),
                (["query", "select x.0,count(distinct x.00) from logs group by x.0"], big, b"distinct limit")]:
            with self.subTest(command=args[0], size=path.stat().st_size):
                result = subprocess.run([sys.executable, "-I", "-c", measure, ROOT / "build/bloodlog",
                                         *args, "-j", "1", "--max-buffer-bytes", "2097152", path],
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 2, result.stderr[:300])
                self.assertIn(diagnostic, result.stderr)
                self.assertLess(int(result.stdout), 64 * 1024 * 1024)
        self.assertIn(b"group limit", run_cli("count", "--group-by", paths, big, expect=2).stderr)
        self.assertIn(b"event output", run_cli("scan", "-j", "1", "-s", "a" * 4096, small, expect=2).stderr)

    def test_timeline_sort_does_not_duplicate_group_payloads(self):
        # Distinct minutes keep each output bucket small. Even with LIMIT 1
        # all keys must be retained for chronological sorting.
        path = self.root / "timeline.ndjson"
        with path.open("w") as data:
            for i in reversed(range(1536)):
                data.write(json.dumps({"ts": i * 60, "x": "a" * 32768}) + "\n")
        measure = """
import resource, subprocess, sys
p = subprocess.run(sys.argv[1:], capture_output=True, check=True, timeout=15)
rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
print(rss if sys.platform == 'darwin' else rss * 1024, p.stdout.decode()[:40])
"""

        def peak(command):
            proc = subprocess.run([sys.executable, "-I", "-c", measure, ROOT / "build/bloodlog",
                                   command, "--bucket", "1m", "--group-by", "x", "--limit", "1", "-j", "1", path],
                                  capture_output=True, check=True, timeout=20)
            rss, first = proc.stdout.split(maxsplit=1)
            if command == "timeline":
                self.assertTrue(first.startswith(b"1970-01-01T00:00:00Z  1"))
            return int(rss)

        # The equivalent grouped count carries the same payload. Allow
        # allocator variation but less than one extra copy of the keys.
        self.assertLess(peak("timeline"), peak("count") + 24 * 1024 * 1024)

    def test_nested_keys_charge_only_last_decoded_member(self):
        data = r'{"ts":0,"x":[{"é":{"old":123},"\u00e9":1.00}]}'
        value = '[{"é":1.00}]'.encode()
        group = b'{"x":' + value + b'}'
        for args, size in [
                (["query", "select count(distinct x) from logs"], len(value)),
                (["count", "--group-by", "x"], len(group)),
                (["timeline", "--bucket", "1m", "--group-by", "x", "-f", "json"], 20 + len(group))]:
            with self.subTest(args=args):
                expected = run_cli(*args, data=data).stdout
                self.assertEqual(run_cli(*args, "--max-buffer-bytes", size, data=data).stdout, expected)
                run_cli(*args, "--max-buffer-bytes", size - 1, data=data, expect=2)

    def test_profile_exact_integer_filter_outside_machine_range(self):
        data = '{"id":18446744073709551616}\n{"id":18446744073709551617}'
        report = json.loads(run_cli("profile", "-f", "json", "-w", "id>18446744073709551616", data=data).stdout)
        self.assertEqual(report["events"], 1)
        self.assertEqual(report["fields"][0]["top_values"], [{"value": 18446744073709551617, "count": 1}])

    def test_explicit_and_inferred_sysmon_time_agree(self):
        for suffix in ("", "Z", "+01:00"):
            with self.subTest(suffix=suffix):
                data = '{"UtcTime":"2026-01-01 01:00:00.123' + suffix + '"}'
                args = ["timeline", "--bucket", "1h", "-f", "ndjson"]
                hour = "00" if suffix == "+01:00" else "01"
                expected = [{"bucket_start": f"2026-01-01T{hour}:00:00Z", "count": 1}]
                self.assertEqual(events(*args, data=data), expected)
                self.assertEqual(events(*args, "--time", "UtcTime", data=data), expected)

    def test_buffer_boundaries(self):
        data = '{"a":"x"}\n'
        self.assertEqual(run_cli("scan", "-s", "a", "--max-buffer-bytes", 10, data=data).stdout, data.encode())
        run_cli("scan", "-s", "a", "--max-buffer-bytes", 9, data=data, expect=2)
        q = "select count(distinct a) from logs"
        self.assertEqual(events("query", q, "--max-buffer-bytes", 3, data=data * 2), [{"count_distinct": 1}])
        run_cli("query", q, "--max-buffer-bytes", 2, data=data, expect=2)

    def test_distinct_exact_sqlite_parity_across_files(self):
        import sqlite3
        query = "SELECT host, count(*), count(DISTINCT user) FROM logs WHERE x=1 GROUP BY host ORDER BY count(*) DESC"
        rows = [{"host": str(i % 11), "user": None if i % 5 == 0 else str(i % 73), "x": i % 2}
                for i in range(31000)]
        files = [self.root / name for name in ("a.ndjson", "b.ndjson")]
        files[0].write_text(ndjson(rows[:28000]))
        files[1].write_text(ndjson(rows[28000:]))
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("create table logs(host, user, x)")
        db.executemany("insert into logs values(:host, :user, :x)", rows)
        oracle = {host: (count, distinct) for host, count, distinct in db.execute(query)}
        a = events("query", query, "-j", 1, *files)
        self.assertEqual({r["host"]: (r["count"], r["count_distinct"]) for r in a}, oracle)
        self.assertEqual(a, events("query", query, "-j", 4, *files))

    def test_distinct_empty_types_and_overflow(self):
        q = "select count(*), count(distinct nested.u) from logs"
        self.assertEqual(events("query", q), [{"count": 0, "count_distinct": 0}])
        rows = ndjson([{"nested": {"u": u}} for u in (None, 1, True, "1", "", "1")]+[{}])
        self.assertEqual(events("query", q, data=rows), [{"count": 7, "count_distinct": 4}])
        result = run_cli("query", q, "--max-distinct", 3, data=rows, expect=2)
        self.assertIn(b"distinct limit", result.stderr)
        self.assertFalse(result.stdout)
        for i in range(2):
            (self.root / str(i)).write_text(json.dumps({"nested": {"u": i}}))
        result = run_cli("query", q, "--max-distinct", 1, self.root / "0", self.root / "1", expect=2)
        self.assertIn(b"distinct limit", result.stderr)
        for expr in ("count(distinct *)", "count(distinct x),count(distinct y)", "count(*),count(*)"):
            run_cli("query", f"select {expr} from logs", expect=2)

    def test_differential_parallel_filter_and_groups(self):
        rng = random.Random(37)
        choices = ["alice", "BOBÉ", "user \u2764", "a,b", "edge\ncase"]
        rows = [{"id": i, "data": {"users": [rng.choice(choices)]},
                 "code": rng.randrange(-128, 300), "msg": "quoted \"x\" " * rng.randrange(1, 6)}
                for i in range(25000)]
        wanted = [{"id": r["id"], "data.users.0": r["data"]["users"][0]}
                  for r in rows if (r["code"] >= 42 or r["code"] < -50)
                  and r["data"]["users"][0] != "alice"]
        path = self.root / "unordered.ndjson"
        path.write_text(ndjson(rows).replace("\n", "\r\n"))
        query = "(code >= 42 or code < -50) and not data.users.0=alice"
        outputs = []
        for threads in (1, 2, 4, 9):
            proc = run_cli(path, "-j", threads, "-s", "id,data.users.0", "-w", query, "--stats")
            self.assertEqual(list(map(json.loads, proc.stdout.splitlines())), wanted)
            stats = json.loads(proc.stderr)
            self.assertEqual((stats["matched"], stats["rows"]), (len(wanted), len(rows)))
            self.assertEqual(stats["max_partitions"], threads)
            outputs.append(proc.stdout)
        self.assertTrue(all(o == outputs[0] for o in outputs))
        counts = collections.Counter(r["data.users.0"] for r in wanted)
        query = f"SELECT data.users.0, count(*) FROM logs WHERE {query} GROUP BY data.users.0 ORDER BY count DESC"
        self.assertEqual(events("query", query, path), [
            {"data.users.0": k, "count": n} for k, n in counts.most_common()
        ])

    def test_json_documents_cross_reads(self):
        rows = [{"row": n, "s": "abc\n"} for n in range(100)]
        for row in rows:
            row["payload"] = "\u263a" * 5120
        data = json.dumps(rows, indent=2, ensure_ascii=False)
        self.assertEqual(events("-i", "json", "-s", "row", data=data),
                         [{"row": n} for n in range(len(rows))])
        single = run_cli("-i", "json", "-f", "json", data=' {\n "item": 1 \n}')
        self.assertEqual(json.loads(single.stdout), [{"item": 1}])
        self.assertEqual(events("-i", "json", data="[]"), [])
        for bad in ["", " ", "[", "[{},]", "{}{}", '[{"a":1}', "[null]", '[{"a": 1},,{}]', '[{"a": "x\ny"}]']:
            run_cli("-i", "json", data=bad, expect=2)

    def test_big_single_line_and_record_guard(self):
        path = self.root / "big.ndjson"
        path.write_bytes(b'{"n":1,"padding":"' + b"x" * (2**21 + 3) + b'"}\n{"n":2}')
        self.assertEqual(events(path, "-s", "n"), [{"n": 1}, {"n": 2}])
        huge = b'{"a":"' + b"a" * (8 * 2**20) + b'"}'
        result = run_cli(data=huge, expect=2)
        self.assertIn(b"8 MiB", result.stderr)

    def test_stdin_malformed_lines_and_positions(self):
        data = b'\r\n{"n":1}\n{"n":2}\ninvalid\n{"n":"\xff"}\n{"n":4}'
        p = run_cli("count", data=data, expect=2)
        self.assertIn(b":4:", p.stderr)
        partial = run_cli("--skip-invalid", "-", data=data)
        self.assertEqual(json.loads(partial.stderr)["invalid"], 2)
        self.assertEqual(list(map(json.loads, partial.stdout.splitlines())), [{"n":1},{"n":2},{"n":4}])
        run_cli("count", "-j", "33", data=data, expect=2)
        run_cli("-i", "not-a-format", expect=2)
        run_cli("--where", "a ~ '[invalid'", expect=2)
        run_cli("count", "--select", "a", expect=2)
        run_cli("--", self.root / "absent", expect=1)

    def test_streaming_stdin_emits_before_eof(self):
        import selectors
        with subprocess.Popen([CLI, "--select", "id"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                proc.stdin.write(b'{"id":47}\n')
                proc.stdin.flush()
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    self.assertTrue(selector.select(timeout=4), "stdout blocked waiting for EOF")
                self.assertEqual(json.loads(proc.stdout.readline()), {"id": 47})
                proc.stdin.close()
                self.assertEqual(proc.wait(timeout=5), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()

    def test_audit_window_streams_evidence_at_the_watermark_then_drains(self):
        import selectors

        def syscall(ts):
            prefix = f"msg=audit({ts}.000:{ts}):"
            return (f"node=h type=SYSCALL {prefix} arch=c00000b7 syscall=221 pid=14 ppid=1\n"
                    f"node=h type=EOE {prefix}\n").encode()

        args = ["correlate", "-i", "auditd", "--by", "host", "--within", "4s", "--threshold", "2",
                "--watermark", "5s", "--late", "drop", "-f", "blooddb", "--rule-id", "demo", "--stats"]
        start = syscall(10) + syscall(8) + syscall(15)
        end = syscall(9) + syscall(16)
        with subprocess.Popen([CLI, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                # The event at 15s releases both 8s and 10s before stdin closes.
                proc.stdin.write(start)
                proc.stdin.flush()
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    self.assertTrue(selector.select(timeout=5), "did not release a ready audit window")
                early = json.loads(proc.stdout.readline())
                late, stderr = proc.communicate(end, timeout=5)
                self.assertEqual(proc.returncode, 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
        final = json.loads(late)
        self.assertEqual([early, final], events(*args, data=start + end))
        for doc, first, last in [(early, 2, 1), (final, 3, 5)]:
            self.assertEqual(doc["first_source"], {"path": "-", "row": first, "record": first * 2 - 1})
            self.assertEqual(doc["source"], {"path": "-", "row": last, "record": last * 2 - 1})
        stats = json.loads(stderr)
        self.assertEqual((stats["rows"], stats["audit_lines"], stats["late"], stats["detections"]),
                         (5, 10, 1, 2))

    def test_csv_quotes_newlines_and_utf8_bom(self):
        source = self.root / "input.csv"
        with source.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["id", "message"])
            writer.writerow(["01", "one,\n\"two\""])
            writer.writerow(["02", "💡" * 17000])
        self.assertEqual(events(source), [{"id": "01", "message": 'one,\n"two"'},
                                          {"id": "02", "message": "💡" * 17000}])
        for bad in ['a,a\n1,2\n', 'a,b\n1\n', 'a,b\n1,"bad', 'a,\n1,2\n']:
            run_cli("-i", "csv", data=bad, expect=2)
        p = run_cli("-i", "csv", "--skip-invalid", data="a,b\n1,2\n3\n4,5\n")
        self.assertEqual(json.loads(p.stderr)["invalid"], 1)
        self.assertEqual(len(p.stdout.splitlines()), 2)

    def test_export_atomicity_and_html_safety(self):
        text = '<svg onload="bad">&<script>alert(1)</script>'
        out = self.root / "report.htm"
        self.assertEqual(run_cli("-f", "html", "-o", out, data=ndjson([{"s": text}])).stdout, b"")
        content = out.read_text()
        self.assertIn("&lt;script&gt;", content)
        self.assertNotIn("<svg", content)
        self.assertNotIn("<script", content)
        self.assertIn("Content-Security-Policy", content)
        self.assertIn("<summary>Full JSON</summary>", content)
        self.assertIn("Rows matched", content)
        self.assertIn("Results shown", content)
        run_cli("-o", out, data="{}", expect=2)
        self.assertEqual(out.read_text(), content)
        broken = self.root / "partial.json"
        run_cli("-o", broken, "-f", "json", "--limit", 1, data='{"n":1}\n' * 20000 + "bad", expect=2)
        self.assertEqual(list(self.root.iterdir()), [out])
        self.assertEqual(out.stat().st_mode & 0o077, 0)
        run_cli("-o", broken, "-f", "json", data="{}\n{}")
        self.assertEqual(json.loads(broken.read_text()), [{}, {}])

    def test_existing_file_created_during_scan_is_preserved(self):
        import time
        out = self.root / "result.json"
        with subprocess.Popen([CLI, "count", "--stats", "-o", out],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                # The input pipe is still open, so the file is staged only.
                until = time.monotonic() + 5
                while not any(self.root.iterdir()) and time.monotonic() < until:
                    time.sleep(0.01)
                self.assertTrue(any(self.root.iterdir()))
                self.assertFalse(out.exists())
                out.write_text("someone else's work")
                stdout, stderr = proc.communicate(b'{"x":1}\n', timeout=5)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(stdout, b"")
                self.assertNotIn(b'"emitted"', stderr)
                self.assertEqual(out.read_text(), "someone else's work")
                self.assertEqual(list(self.root.iterdir()), [out])
            finally:
                if proc.poll() is None:
                    proc.kill()

    def test_bad_csv_does_not_move_previous_evidence(self):
        source = self.root / "skipped.csv"
        source.write_text("ts,k,stage\n1,a,start\ninvalid\n2,a,end\n3,b,start\n4,b,end\n")
        result = run_cli("correlate", "--by", "k", "--first", "stage=start",
                         "--then", "stage=end", "--within", "5s", "--skip-invalid", source)
        pairs = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([(r["first_row"], r["last_row"]) for r in pairs], [(1, 3), (4, 5)])
        self.assertEqual(json.loads(result.stderr)["rows"], 5)
        self.assertEqual(json.loads(result.stderr)["invalid"], 1)

    def test_utf8_bom_across_pipe_reads(self):
        import time
        for kind, body in (("ndjson", b'{"ok":"yes"}\n'), ("json", b'[{"ok":"yes"}]'),
                           ("csv", b"ok\nyes\n")):
            with self.subTest(kind=kind), subprocess.Popen(
                    [CLI, "-i", kind], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE) as proc:
                for byte in b"\xef\xbb\xbf":
                    proc.stdin.write(bytes([byte]))
                    proc.stdin.flush()
                    time.sleep(0.01)
                out, err = proc.communicate(body, timeout=5)
                self.assertEqual((proc.returncode, err), (0, b""))
                self.assertEqual(json.loads(out), {"ok": "yes"})

    def test_audit_arm64_event_and_line_modes(self):
        source = ROOT / "examples/arm64.audit"
        original = source.read_text().splitlines()
        joined = events("--with-source", source)
        self.assertEqual([(h["source"]["record"], h["source"]["row"]) for h in joined], [(1, 1), (7, 2)])
        a = joined[0]["event"]
        self.assertEqual(a["raw"].splitlines(), original[:6])
        self.assertEqual([r["raw"] for r in a["audit_records"]], original[:6])
        self.assertEqual(a["argv"], ["runner", "sample file"])
        self.assertEqual(a["proctitle"], "runner\0sample file")
        self.assertEqual(a["audit_lines"], list(range(1, 7)))
        self.assertEqual((a["cwd"], a["paths"][0]["name"], a["a0"]), ("/opt/demo", "/opt/demo/runner", "414243"))
        lines = events("--audit-mode", "line", source)
        self.assertEqual([r["raw"] for r in lines], original)
        self.assertEqual(lines[1]["a1"], "sample file")
        self.assertEqual(lines[6]["comm"], "echo")
        nodes = events("tree", source)
        self.assertEqual([(v["pid"], v["parent"]) for v in nodes], [("27", None), ("28", 1)])

    def test_audit_interleaving_expiry_and_limits(self):
        lines = [
            "node=A type=CWD msg=audit(10.0:1): cwd=2F746D70",
            "node=B type=SYSCALL msg=audit(10.0:1): pid=22",
            "node=B type=EOE msg=audit(10.0:1):",
            'node=A type=SYSCALL msg=audit(10.0:1): pid=11 comm="414243"',
            "node=A type=EXECVE msg=audit(10.0:1): argc=2 a0=414243 a1_len=8 a1[0]=C389C3",
            "node=A type=EXECVE msg=audit(10.0:1): a1[1]=88",
            "node=A type=PATH msg=audit(10.0:1): name=2F61",
            "node=A type=PATH msg=audit(10.0:1): name=2F62",
            "node=A type=EOE msg=audit(10.0:1):",
            "node=A type=SYSCALL msg=audit(11.0:2): pid=12",
            "node=A type=PROCTITLE msg=audit(13.0:3): proctitle=61006200",
        ]
        data = "\r\n".join(lines)
        proc = run_cli("-i", "auditd", "--stats", "--with-source", data=data)
        got = list(map(json.loads, proc.stdout.splitlines()))
        self.assertEqual([h["source"]["record"] for h in got], [1, 2, 10, 11])
        a, b, c, d = [v["event"] for v in got]
        self.assertEqual((a["pid"], b["pid"], a["host"], b["host"]), ("11", "22", "A", "B"))
        self.assertEqual(a["argv"], ["ABC", "ÉÈ"])
        self.assertEqual(a["comm"], "414243")
        self.assertEqual(d["argv"], ["a", "b"])
        self.assertEqual([r["name"] for r in a["paths"]], ["/a", "/b"])
        self.assertEqual([v["audit_end"] for v in (a, b, c, d)], ["eoe", "eoe", "timeout", "eof"])
        self.assertEqual(json.loads(proc.stderr)["audit_without_eoe"], 2)
        run_cli("-i", "auditd", "--audit-max-pending", 1, data=data, expect=2)
        run_cli("-i", "auditd", "--audit-mode", "line", "--audit-timeout", "5s", data=data, expect=2)
        more = events("-i", "auditd", "--audit-timeout", "3s", data=data)
        self.assertEqual(more[2]["audit_end"], "eof")

    def test_audit_split_kernel_lengths_and_quote_provenance(self):
        long_text = "éééééé" * 954
        encoded = long_text.encode().hex().upper()
        quoted = "4142" * 950
        prefix = "type=EXECVE msg=audit(1770000000.1:99): "
        rows = [f'{prefix}argc=6 a0="true" a1_len={len(encoded)} a1[0]={encoded[:7462]}',
                f'{prefix}a1[1]={encoded[7462:14822]}', f'{prefix}a1[2]={encoded[14822:]}',
                f'{prefix}a2_len={len(quoted)} a2[0]="{quoted[:777]}"',
                f'{prefix}a2[1]="{quoted[777:]}" a3_len=6 a3[0]=4142 a4_len=4 a4[0]="41" a4[1]=42 a5="tail"']
        joined, = events("-i", "auditd", data="\n".join(rows))
        self.assertEqual(joined["argv"], ["true", long_text, quoted, None, None, "tail"])
        self.assertEqual(joined["raw"], "\n".join(rows))
        self.assertEqual(joined["audit_records"][1]["a1[1]"], encoded[7462:14822])

    def test_audit_enriched_separator_and_literal_backslashes(self):
        # Kernel double quotes surround the original bytes. An argument
        # ending in a backslash must not consume the next field/argument.
        rows = [
            'type=SYSCALL msg=audit(100.001:1): arch=c00000b7 syscall=221 pid=14 ppid=1 '
            'key=(null)\x1dARCH=aarch64 SYSCALL=execve',
            r'type=EXECVE msg=audit(100.001:1): argc=5 a0="true" a1="C:\" a2="done" '
            r'a3_len=4 a3[0]="a\" a3[1]="bc" a4=612262',
            'type=PATH msg=audit(100.001:1): name=2F746D70\x1dOUID="root" OGID="root"',
            'type=PROCTITLE msg=audit(100.001:1): proctitle=74727565\x1dLABEL=user',
            'type=EOE msg=audit(100.001:1):',
        ]
        wire = "\n".join(rows)
        parts = events("--audit-mode", "line", "-i", "auditd", data=wire)
        self.assertEqual([r["raw"] for r in parts], rows)
        self.assertEqual((parts[0]["key"], parts[0]["ARCH"], parts[0]["SYSCALL"]),
                         ("(null)", "aarch64", "execve"))
        self.assertEqual((parts[1]["a1"], parts[1]["a2"]), ("C:\\", "done"))
        self.assertEqual((parts[2]["name"], parts[2]["OUID"]), ("/tmp", "root"))
        self.assertEqual((parts[3]["proctitle"], parts[3]["LABEL"]), ("true", "user"))
        joined, = events("-i", "auditd", data=wire)
        self.assertEqual(joined["raw"], wire)
        self.assertEqual(joined["audit_records"], parts)
        self.assertEqual(joined["argv"], ["true", "C:\\", "done", "a\\bc", 'a"b'])
        self.assertEqual(joined["paths"][0]["OUID"], "root")

    def test_audit_partitions_and_invalid_positions(self):
        pattern = (ROOT / "examples/arm64.audit").read_text().splitlines()
        path = self.root / "large.auditd"
        path.write_text("\n".join(["bad", ""] + pattern * 1850))
        outputs = []
        for jobs in (1, 7):
            proc = run_cli("--with-source", "-s", "pid,argv.0", "--skip-invalid", "--stats", "-j", jobs, path)
            outputs.append(proc.stdout)
            r = list(map(json.loads, proc.stdout.splitlines()))
            self.assertEqual([(v["source"]["record"], v["source"]["row"]) for v in r],
                             [(i*9 + at + 2, i*2+j+2) for i in range(1850) for j, at in enumerate((1, 7))])
            self.assertEqual(json.loads(proc.stderr)["invalid"], 1)
            self.assertGreater(json.loads(proc.stderr)["batches"], 2)
        self.assertEqual(outputs[0], outputs[1])

    def test_interleaved_inputs_syslog_audit_json_and_csv(self):
        files = {
            "data.json": '[{"host":"simple"}]',
            "user.syslog": '<34>Oct  9 10:11:12 host-1 app[12]: hi',
            "audit.log": 'node=host-2 type=SYSCALL msg=audit(1710000000.017:123): pid=27 exe="a b"',
            "sample.csv": "host,m\nhost-3,hello\n",
            "stream.jsonl": '{"host":"host-4"}',
        }
        paths = []
        for name, value in files.items():
            path = self.root / name
            paths.append(path)
            path.write_text(value)
        self.assertEqual(events("-s", "host", *paths),
                         [{"host": h} for h in ["simple","host-1","host-2","host-3","host-4"]])
        self.assertEqual(events("--group-by", "host", "--top", "2", *paths),
                         [{"group":{"host":h},"count":1} for h in ("simple","host-1")])
        run_cli("--group-by", "host", "--max-keys", "2", *paths, expect=2)
        run_cli("-i", "syslog", data="<999>bad", expect=2)
        run_cli("-i", "auditd", data="nonsense", expect=2)

    def test_sigma_multiple_documents_and_source_policy(self):
        rule = (ROOT / "examples/rules/process.yml").read_text()
        path = self.root / "multi.yml"
        path.write_text(rule + "---\n" + rule.replace("Lab report export", "Other").replace("b234bab1", "f234bab1"))
        sample = ROOT / "examples/processes.ndjson"
        parsed = events("sigma", "-r", path, "--strict-source", "-s", "User", sample)
        self.assertEqual([r["title"] for r in parsed], ["Lab report export", "Other"])
        self.assertTrue(all(r["source_verified"] and r["event"] == {"User":"alex"} for r in parsed))
        no_meta = json.loads(sample.read_text().splitlines()[-1])
        del no_meta["logsource"]
        self.assertEqual(events("sigma", "-r", path, "--strict-source", data=json.dumps(no_meta)), [])
        self.assertFalse(events("sigma", "-r", path, data=json.dumps(no_meta))[0]["source_verified"])
        path.write_text(rule.replace("|endswith", "|unknown"))
        run_cli("sigma", "-r", path, sample, expect=2)

    def test_sigma_prefilter_differential(self):
        rng = random.Random(755)
        probes = [
            ("EventID: [1, 4688]\n    Image|endswith: '.exe'", "a and not b"),
            ("Image: '*alpha*beta?.exe'", "a or b"),
            ("Image|re|i: '^.*alpha.*\\.exe$'", "a"),
            ("Image|re: '^(foo)?(beta|delta)\\.exe$'", "a"),
            ("Image|contains|all: ['alpha', 'beta']", "a"),
            ("Image|contains|cased: ALPHA", "a"),
            ("Image|contains|windash: '-beta'", "a"),
            ("Image|contains: '-beta'", "a"),
            ("Image|contains: ['alpha', 'other?']", "a"),
            ("Image|contains: 'tést'", "a"),
            ("Image|contains: 'abc'", "not a"),
            ("EventID: 7", "a or b"),
            ("EventID: [1, 2]", "not a and b"),
            ("EventID: 2", "1 of them"),
            ("EventID: 1", "all of them"),
            ("EventID: 2", "a"),
            ("EventID|all: [1, 2]", "a"),
            ("User|exists: false", "a and not b"),
            ("Image: null", "a"),
            ("binding|fieldref: User", "a"),
            ("- 'key value'", "a"),
            ("- EventID: 3\n    - User: analyst", "a"),
            ("- EventID: 4\n    - EventID: 5", "a"),
        ]
        rules = self.root / "probes.yml"
        def doc(i, field, expr):
            return (f"title: probe{i}\nlogsource:\n  product: windows\n  category: process_creation\n"
                    f"detection:\n  a:\n    {field}\n  b:\n    User: analyst\n  condition: {expr}\n")
        rules.write_text("---\n".join(doc(i, *p) for i, p in enumerate(probes)))
        vals = [None, "beta.exe", "delta.exe", "C:\\ALPHA\\beta1.exe", "tÉsT", "alpha—beta",
                "alpha/beta", "delta2.exe", 7, ["alpha", "Beta"], ["abc", "alpha/beta"],
                {"child": "key value"}, "x" * 2048 + "alphaALPHA.exe"]
        rows = []
        for i in range(1200):
            event = {"index": i, "binding": "analyst", "noise": {"a": [i, None, "KEY value" if i % 23 == 0 else ""]}}
            if i % 7:
                event["logsource"] = {"product": rng.choice(["windows", "linux", "WINDOWS"]),
                                      "category": rng.choice([["other", "process_creation"], "process_creation", "other"]),
                                      "service": f"test{i % 39}"}
            if i % 4:
                event["User"] = rng.choice(["analyst", "office", None])
            if i % 11:
                event["Image"] = rng.choice(vals)
            if i % 5:
                event["EventID"] = rng.choice(["1", 1, None, ["2", 1], 7, 4688, "03", 2, 4, 5, "3", False])
            if i % 13 == 0:
                event["logsource.product"] = "windows"
            rows.append(event)
        rows.append({"Image": "x" * 270000 + "alpha.exe", "noise": "KEY value", "EventID": [1, 2]})
        args = ["sigma", "-r", rules, "--with-source", "--stats", "-s", "index"]
        for flags in ([], ["--strict-source"]):
            baseline = run_cli(*args, *flags, "--sigma-mode", "linear", "-j", 1, data=ndjson(rows))
            self.assertTrue(baseline.stdout)
            for jobs in (1, 5):
                indexed = run_cli(*args, *flags, "-j", jobs, data=ndjson(rows))
                self.assertEqual(indexed.stdout, baseline.stdout)
                stats = json.loads(indexed.stderr)
                self.assertGreater(stats["sigma_eventid_rules"], 0)
                self.assertGreater(stats["sigma_pruned"], 0)
                self.assertLess(stats["sigma_candidates"], json.loads(baseline.stderr)["sigma_candidates"])
        run_cli("count", "--sigma-mode", "auto", expect=2)
        run_cli(*args, "--sigma-mode", "fastest", expect=2)

    def test_sigma_ordinary_processes_and_noisy_near_misses(self):
        sample = (ROOT / "examples/rules/process.yml").read_text()
        rules = self.root / "negative.yml"
        rules.write_text(sample + "\n---\n" + sample.replace("Lab report export", "Another")
                         .replace(r"'\report.exe'", "'log*.exe'").replace("|endswith", ""))
        base = {"logsource": {"product": "windows", "category": "process_creation"},
                "Image": r"C:\Tools\report.exe", "EventID": 1, "CommandLine": "--export --json", "User": "admin"}
        variants = [{"EventID": 2}, {"Image": r"C:\Apps\report.exe.bak"}, {"Image": "log.exe.txt"},
                    {"CommandLine": "--json"}, {"CommandLine": None}, {"User": "SYSTEM"},
                    {"logsource": {"product": "windows", "category": "network_connection"}}]
        rows = [dict(base, **variants[i % len(variants)], random_counter=i, note="unrelated --export log.exe")
                for i in range(10000)]
        for mode in ("linear", "auto"):
            args = ["sigma", "-r", rules, "--strict-source", "--sigma-mode", mode]
            self.assertEqual(events(*args, data=ndjson(rows)), [])
            self.assertEqual([x["title"] for x in events(*args, data=ndjson([base]))], ["Lab report export"])

    def test_sigma_directory_validation_and_mixed_diagnostics(self):
        rules = self.root / "rules"
        sub = rules / "a"
        sub.mkdir(parents=True)
        rule = (ROOT / "examples/rules/process.yml").read_text()
        (sub / "one.yml").write_text(rule)
        (rules / "two.yaml").write_text(rule.replace("Lab report export", "Also"))
        (sub / "already").symlink_to(rules, target_is_directory=True)
        (rules / "ignored.txt").write_text("not a rule")
        valid = run_cli("sigma-check", rules)
        self.assertEqual(json.loads(valid.stderr)["compiled_rules"], 2)
        self.assertEqual(valid.stdout, b"")
        # Explicit symlinks (and Linux /dev/fd/<n> procfs links) are accepted as rule operands.
        linked = self.root / "linked-rule.yml"
        linked.symlink_to(sub / "one.yml")
        self.assertEqual(json.loads(run_cli("sigma-check", linked).stderr)["compiled_rules"], 1)
        found = events("sigma", "-r", rules, ROOT / "examples/processes.ndjson")
        self.assertEqual([x["title"] for x in found], ["Lab report export", "Also"])
        (rules / "bad.yml").write_text(rule.replace("|endswith", "|not-a-modifier"))
        result = run_cli("sigma-check", rules, expect=2)
        self.assertEqual(json.loads(result.stderr)["rejected_files"], 1)
        self.assertTrue(json.loads(result.stdout)["file"].endswith("bad.yml"))
        run_cli("sigma", "-r", rules, ROOT / "examples/processes.ndjson", expect=2)

    def direct_sink(self, *producer_args):
        # Record every attempted put, including replays with identical document IDs.
        tool = self.root / "db-tool"
        tool.write_text("""#!/usr/bin/env python3
import json, pathlib, sys
writes = pathlib.Path("writes")
if sys.argv[1] == "batch":
    with writes.open("ab") as out:
        for line in sys.stdin.buffer:
            out.write(line)
            print(json.dumps({"op": "put", "id": json.loads(line)["id"], "rev": 1}))
elif writes.exists():
    print(json.dumps({"commit": 1, "parents": [], "rev": 1, "changes": len(writes.read_bytes().splitlines())}))
""")
        tool.chmod(0o700)
        return subprocess.run([CLI, "export-blooddb", self.root, "--checkpoint", "progress.json",
                               "--", "sigma", "-r", ROOT / "examples/correlation/auth.yml", *producer_args],
                              cwd=self.root, env={**os.environ, "BLOODDB_BIN": str(tool)},
                              capture_output=True, input=b"", timeout=15)

    def test_blooddb_zero_row_checkpoint_checks_digest(self):
        source = ROOT / "examples/auth.ndjson"
        first = self.direct_sink(source)
        self.assertEqual(first.returncode, 0, first.stderr)
        path = self.root / "progress.json"
        saved = json.loads(path.read_text())
        self.assertEqual(saved["rows"], 6)
        saved["rows"] = 0
        path.write_text(json.dumps(saved))
        writes = self.root / "writes"
        original = writes.read_bytes()
        replay = self.direct_sink(source)
        self.assertEqual(writes.read_bytes(), original)
        self.assertNotEqual(replay.returncode, 0)
        self.assertIn(b"prefix differs", replay.stderr)

    def test_blooddb_filename_after_separator(self):
        (self.root / "-o").write_bytes((ROOT / "examples/auth.ndjson").read_bytes())
        rejected = self.direct_sink("-o", "out")
        self.assertIn(b"sink owns the output", rejected.stderr)
        result = self.direct_sink("--", "-o")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["documents"], 6)

    def test_blooddb_formats_identity_and_duplicate_protection(self):
        source = self.root / 'é:"x".ndjson'
        base = ROOT / "examples/correlation/auth.yml"
        row = {"event": "failure", "data": {"text": "a\nb:\u2028c"}, "host": "u"}
        source.write_text("\n" + ndjson([row] * 900))
        args = ["sigma", "-r", base]
        direct = events(*args, "-j", 1, "--format", "blooddb", source)
        self.assertEqual(len({d["id"] for d in direct}), 900)
        self.assertEqual(direct[0]["schema"], "bloodlog.detection.v1")
        self.assertEqual(direct[0]["event"], row)
        self.assertEqual(direct[0]["source"], {"path": str(source), "record": 2, "row": 1})
        wrapped = events(*args, "-j", 5, "-f", "blooddb-batch", source)
        self.assertEqual(wrapped, [{"op": "put", "id": d["id"], "doc": d} for d in direct])
        extra = self.root / "other.ndjson"
        extra.write_text(json.dumps(row))
        projected = events(*args, "-f", "blooddb", "-s", "host", extra, source)
        self.assertEqual([r["id"] for r in projected[1:]], [r["id"] for r in direct])
        self.assertEqual(projected[1]["source"]["row"], 2)
        self.assertNotEqual(projected[0]["id"], projected[1]["id"])
        self.assertEqual(projected[0]["event"], {"host": "u"})
        run_cli(*args, "-f", "blooddb", source, source, expect=2)
        run_cli(*args, "-f", "blooddb", "-r", base, source, expect=2)
        run_cli("count", "-f", "blooddb", expect=2)
        run_cli("tree", "-f", "blooddb-batch", expect=2)
        run_cli(*args, "-f", "blooddb", "--rule-id", "x", expect=2)
        rule = self.root / "no-id.yml"
        rule.write_text("title: report\nname: lab\nlogsource: {}\ndetection:\n  hit:\n    event: failure\n  condition: hit\n")
        doc, = events("sigma", "-r", rule, "-f", "blooddb", extra)
        self.assertEqual(doc["rule_id"], "lab")

    def test_blooddb_limits_preserve_original_evidence(self):
        target = self.root / "invalid.jsonl"
        args = ["sigma", "-r", ROOT / "examples/correlation/auth.yml", "-f", "blooddb"]
        for value in ["18446744073709551615", "1e-9999", "2e400", '{"a":1,"\\u0061":2}',
                      "[" * 63 + "1" + "]" * 63]:
            payload = '{"event":"failure","v":' + value + "}\n"
            result = run_cli(*args, "-o", target, data=payload, expect=2)
            self.assertIn(b"BloodDB", result.stderr)
            self.assertFalse(target.exists())
            self.assertEqual(events(*args, "-s", "event", data=payload)[0]["event"], {"event": "failure"})
        values = [-(2**63), 2**63 - 1, 0.0, 0e100, 1.25, 1e-100, "18446744073709551615"]
        self.assertEqual([r["event"]["v"] for r in events(*args, data=ndjson(
            [{"event": "failure", "v": v} for v in values]))], values)

    def test_blooddb_correlation_sources_follow_event_time(self):
        folder = ROOT / "examples/correlation"
        a = self.root / "later.jsonl"
        b = self.root / "earlier.jsonl"
        a.write_text('\n{"ts":4,"event":"export","user":"u","host":"a"}\n')
        b.write_text(ndjson([{"ts": 2, "event": "failure", "user": "u", "host": "a"},
                             {"ts": 3, "event": "success", "user": "u", "host": "a"}]))
        args = ["sigma", "-r", folder / "auth.yml", "-r", folder / "export.yml",
                "--correlation", folder / "chain.yml", "--watermark", "5s", a, b]
        doc, = events(*args, "-f", "blooddb")
        self.assertEqual(doc["schema"], "bloodlog.correlation.v1")
        self.assertEqual(doc["rows"], [2, 3, 1])
        self.assertEqual(doc["first_source"], {"path": str(b), "row": 2, "record": 1})
        self.assertEqual(doc["source"], {"path": str(a), "row": 1, "record": 2})
        self.assertEqual(doc["sources"], [doc["first_source"], {"path": str(b), "row": 3, "record": 2}, doc["source"]])
        self.assertEqual(events(*args, "-f", "blooddb-batch")[0]["doc"], doc)
        query = ["correlate", "--by", "user", "--watermark", "5s", "--within", "5s", "-f", "blooddb", a, b]
        two, three = events(*query, "--threshold", 2)
        self.assertEqual(two["source"]["record"], 2)
        self.assertNotEqual(two["id"], three["id"])
        self.assertNotEqual(three["id"], events(*query, "--threshold", 3)[0]["id"])
        self.assertEqual(events(*query, "--threshold", 3, "--rule-id", "auth")[0]["id"],
                         events(*query, "--threshold", 2, "--rule-id", "auth")[1]["id"])

    def test_threshold_against_independent_rolling_window(self):
        rng = random.Random(77)
        rows = []
        expected = []
        queues = collections.defaultdict(collections.deque)
        t = 1710000000
        for n in range(16000):
            t += rng.randrange(2)
            host, user = rng.randrange(4), rng.randrange(3)
            row = {"t": t, "host": host, "u": user, "msg": "text" * 20}
            rows.append(row)
            active = queues[host, user]
            while active and active[0][0] < t - 10:
                active.popleft()
            active.append((t, n + 1))
            if len(active) >= 3:
                expected.append((host, user, active[0][1], n + 1, len(active)))
        path = self.root / "activity.ndjson"
        path.write_text(ndjson(rows))
        args = ["correlate", "--by", "host,u", "--time", "t", "--within", "10s",
                "--threshold", "3", path]
        result = events(*args, "-j", "4")
        self.assertEqual([(r["group"]["host"], r["group"]["u"], r["first_row"],
                           r["last_row"], r["count"]) for r in result], expected)
        self.assertEqual(events(*args, "-j", "1"), result)
        run_cli(*args, "--max-pending", 3, expect=2)

    def test_sigma_window_references_positions_and_time_boundary(self):
        examples = ROOT / "examples"
        folder = examples / "correlation"
        base = folder / "auth.yml"
        for name, first, last, count in (("sequence", 4, 5, 2), ("count", 1, 4, 3)):
            window = folder / f"{name}.yml"
            check = run_cli("sigma-check", "--correlation", window, base)
            self.assertEqual(json.loads(check.stderr), {"compiled_rules": 2, "correlations": 1})
            match, = events("sigma", "-r", base, "--strict-source",
                            "--correlation", window, examples / "auth.ndjson")
            self.assertEqual((match["first_row"], match["last_row"], match["count"]),
                             (first, last, count))
            self.assertTrue(match["source_verified"])
        args = ["sigma", "-r", base, "--correlation", folder / "sequence.yml"]
        rows = [{"host":"a","user":"u","event":e,"ts":t} for t, e in (
            (0, "success"), (1, "failure"), (100, "success"),
            (101, "success"), (301,"success"), (302,"success")
        )]
        rows[2]["user"] = "v"
        rows[3]["host"] = "b"
        result, = events(*args, data=ndjson(rows))
        self.assertEqual((result["first_row"], result["last_row"]), (2, 5))
        self.assertFalse(result["source_verified"])
        self.assertEqual(events(*args, "--strict-source", data=ndjson(rows)), [])
        run_cli(*args, "--select", "user", expect=2)
        run_cli(*args, "--max-pending", 1, data=ndjson([rows[1], rows[1]]), expect=2)
        run_cli("sigma-check", "--correlation", folder / "sequence.yml", base, base, expect=2)

    def test_watermark_and_value_count_against_independent_event_time_sort(self):
        rng = random.Random(237)
        rows = []
        for start in range(0, 3600, 8):
            batch = [{"ts": t, "user": f"u{rng.randrange(16)}", "host": f"h{rng.randrange(5)}",
                      "event": "failure", "padding": "x"*130} for t in range(start, start + 8) for _ in range(2)]
            rng.shuffle(batch)
            rows.extend(batch)
        paths = [self.root / f"{n}.ndjson" for n in range(2)]
        for path, group in zip(paths, [rows[:1435], rows[1435:]]):
            path.write_text(ndjson(group), encoding="utf-8")
        expected, pending, last = [], collections.defaultdict(collections.deque), {}
        suppressed = 0
        for idx, row in sorted(enumerate(rows, 1), key=lambda x: x[1]["ts"]):
            key, ts = row["user"], row["ts"]
            queue = pending[key]
            queue.append((ts, idx, row["host"]))
            while queue[0][0] < ts - 60:
                queue.popleft()
            distinct = len(set(h for _, _, h in queue))
            if distinct >= 3:
                if key in last and ts - last[key] < 15:
                    suppressed += 1
                    continue
                last[key] = ts
                expected.append((key, queue[0][1], idx, distinct))
        demo = ROOT / "examples/correlation"
        for threads in (1, 5):
            proc = run_cli("sigma", "-r", demo / "auth.yml", "--correlation", demo / "distinct.yml",
                           "--watermark", "8s", "--cooldown", "15s", "--stats", "-j", threads, *paths)
            got = list(map(json.loads, proc.stdout.splitlines()))
            self.assertTrue(all(v["type"] == "value_count" and v["field"] == "host" for v in got))
            self.assertEqual([(v["group"]["user"], v["first_row"], v["last_row"], v["count"])
                              for v in got], expected)
            stats = json.loads(proc.stderr)
            self.assertEqual((stats["late"], stats["suppressed"]), (0, suppressed))
            self.assertLessEqual(stats["reorder_peak"], 32)

    def test_event_time_policy_thresholds_and_storm_suppression(self):
        args = ["correlate", "--by", "user", "--within", "1m", "--threshold", 3]
        data = ndjson([{"user": "u", "ts": 100}] * 1000)
        regular = events(*args, data=data)
        self.assertEqual(len(regular), 998)
        p = run_cli(*args, "--cooldown", "10s", "--stats", data=data)
        self.assertEqual(json.loads(p.stdout), regular[0])
        self.assertEqual(json.loads(p.stderr)["suppressed"], 997)
        disorder = ndjson([{"ts": ts, "user": "u"} for ts in (100, 91, 94, 98, 102)])
        run_cli(*args, data=disorder, expect=2)
        run_cli(*args, "--watermark", "6s", "--skip-invalid", data=disorder, expect=2)
        p = run_cli(*args, "--watermark", "6s", "--late", "drop", data=disorder)
        self.assertEqual(json.loads(p.stderr)["late"], 1)
        self.assertEqual([(v["first_row"], v["last_row"]) for v in map(json.loads, p.stdout.splitlines())],
                         [(3, 1), (3, 5)])
        run_cli(*args, "--watermark", "1s", "--max-reorder", "5", data=data, expect=2)

    def test_ordered_sigma_chain_latest_prefix_and_original_positions(self):
        demo = ROOT / "examples/correlation"
        args = ["sigma", "-r", demo / "auth.yml", "-r", demo / "export.yml",
                "--correlation", demo / "chain.yml", "--watermark", "5s"]
        rows = [{"host":"a","user":"u","ts":t,"event":e,"logsource":{"product":"demo","service":"auth"}}
                for t, e in [(4,"export"), (1,"failure"), (3,"success"), (2,"failure"), (4,"failure"),
                             (302,"export"), (303,"export"), (304,"success"), (305,"export")]]
        out = events(*args, "--strict-source", data=ndjson(rows))
        self.assertEqual([v["rows"] for v in out], [[4, 3, 1], [4, 3, 6]])
        self.assertTrue(all(v["count"] == 3 and v["source_verified"] for v in out))
        rows[2].pop("logsource")
        self.assertFalse(any(v["source_verified"] for v in events(*args, data=ndjson(rows))))
        self.assertEqual(events(*args, "--strict-source", data=ndjson(rows)), [])
        run_cli(*args, "--cooldown", "1m", expect=2)

    def test_overlapping_chain_against_backwards_search(self):
        rng = random.Random(4809)
        steps = [f"stage{i}" for i in range(5)]
        rules = self.root / "stages.yml"
        rules.write_text("---\n".join(
            f"title: {stage}\nname: {stage}\nlogsource: {{product: demo}}\n"
            f"detection:\n  sel: {{{stage}: 1}}\n  condition: sel\n" for stage in steps))
        window = self.root / "chain.yml"
        window.write_text("title: Five stages\ncorrelation:\n  type: temporal_ordered\n"
                          f"  rules: [{', '.join(steps)}]\n  timespan: 19s\n  group-by: [user]\n")
        rows = []
        for start in range(0, 1800, 9):
            batch = []
            for ts in range(start, start + 9):
                for _ in range(3):
                    row = {"user": f"u{rng.randrange(4)}", "ts": ts, "padding": "x" * 150}
                    if rng.random() < 0.8:
                        row["logsource"] = {"product": "demo"}
                    row.update({name: 1 for name in steps if rng.random() < 0.45})
                    batch.append(row)
            rng.shuffle(batch)
            rows.extend(batch)
        paths = [self.root / f"{n}.ndjson" for n in range(2)]
        for path, chunk in zip(paths, (rows[:2023], rows[2023:])):
            path.write_text(ndjson(chunk), encoding="utf-8")
        for strict in (False, True):
            # Walk raw events backwards from each possible end. This oracle
            # stores no cached prefixes and never reuses a row in one chain.
            previous = collections.defaultdict(list)
            expected = []
            for position, row in sorted(enumerate(rows, 1), key=lambda x: x[1]["ts"]):
                if strict and "logsource" not in row:
                    continue
                history = previous[row["user"]]
                if steps[-1] in row:
                    chain = [position]
                    for prior_id, prior in reversed(history):
                        if row["ts"] - prior["ts"] > 19:
                            break
                        if steps[-1 - len(chain)] in prior:
                            chain.append(prior_id)
                            if len(chain) == len(steps):
                                expected.append((row["user"], chain[::-1],
                                                 all("logsource" in rows[i-1] for i in chain)))
                                break
                history.append((position, row))
            self.assertGreater(len(expected), 100)
            for jobs in (1, 7):
                output = events("sigma", "-r", rules, "--correlation", window, "--watermark", "8s",
                                "-j", jobs, *(["--strict-source"] if strict else []), *paths)
                self.assertEqual(len(output), len(expected))
                for hit, answer in zip(output, expected):
                    self.assertEqual((hit["group"]["user"], hit["rows"], hit["source_verified"]), answer)

    def test_explicit_sigma_bindings_are_literal_and_required(self):
        source = self.root / "expand.yml"
        source.write_text("title: name list\nlogsource: {}\ndetection:\n"
                          "  sel:\n    node|contains|expand: '%inventory%'\n  condition: sel\n")
        missing = run_cli("sigma-check", source, expect=2)
        self.assertIn("unbound", json.loads(missing.stdout)["error"])
        run_cli("sigma", "-r", source, data="{}", expect=2)
        args = ["--define", "inventory=a*b", "--define", "inventory=west"]
        success = run_cli("sigma-check", *args, source)
        self.assertEqual(json.loads(success.stderr)["compiled_rules"], 1)
        result = events("sigma", "-r", source, *args,
                        data=ndjson([{"node": s} for s in ("a*b", "atb", "WEST-1", "east")]))
        self.assertEqual([x["event"]["node"] for x in result], ["a*b", "WEST-1"])

    def test_sequence_and_process_tree(self):
        auth = ROOT / "examples/auth.ndjson"
        pair = events("correlate", "--first", "event=failure", "--then", "event=success",
                      "--by", "host,user", "--within", "1s", auth)
        self.assertEqual([(p["first_row"], p["last_row"]) for p in pair], [(4, 5)])
        tree = events("tree", ROOT / "examples/processes.ndjson")
        self.assertEqual([(r["parent"], r["depth"]) for r in tree], [(None,0),(1,1),(None,0),(2,2)])
        run_cli("tree", "--max-keys", 1, ROOT / "examples/processes.ndjson", expect=2)
        run_cli("correlate", "--by", "host", "--threshold", "1", "--within", "5m",
                data='{"ts":5,"host":"h"}\n{"ts":4,"host":"h"}', expect=2)

    def test_tree_outline_handles_interleaving_and_nested_process_fields(self):
        batches = [{"host": {"name": h}, "process": {"pid": pid, "parent": {"pid": ppid},
                    "executable": name}} for h, pid, ppid, name in (
                        ("h1", 1, 0, "root"), ("h1", 4, 1, "child"), ("h2", 7, 1, "other"),
                        ("h1", 5, 1, "sibling"), ("h1", 6, 4, "grandchild"),
                    )]
        batches.append({"EventID": 1, "Channel": "System", "ProcessId": 2, "Image": "not sysmon"})
        data = ndjson(batches)
        edges = events("tree", data=data)
        self.assertEqual([x["parent"] for x in edges], [None, 1, None, 1, 2])
        outline = run_cli("tree", "-f", "tree", data=data).stdout.decode().splitlines()
        self.assertEqual([line.split("#")[1].split()[0] for line in outline], ["1","2","5","4","3"])
        self.assertTrue(outline[1].startswith("├─ "))
        self.assertTrue(outline[2].startswith("│  └─ "))
        self.assertTrue(outline[-1].startswith("? "))
        short = run_cli("tree", "-f", "tree", "--limit", 3, data=data).stdout.decode()
        self.assertNotIn("sibling", short)
        self.assertIn("other", short)

    def test_deep_process_lineage_uses_bounded_indentation(self):
        chain = [{"pid": i, "ppid": i-1, "host":"h"} for i in range(1, 3001)]
        result = run_cli("tree", "-f", "tree", data=ndjson(chain))
        lines = result.stdout.decode().splitlines()
        self.assertEqual(len(lines), 3000)
        self.assertIn("(parent #2999)", lines[-1])
        self.assertLess(len(lines[-1]), 256)

    def test_offline_case_example(self):
        observed = subprocess.check_output([sys.executable, ROOT / "examples/pipeline/inspect.py"])
        flags = [json.loads(line)["observation"] for line in observed.splitlines()]
        self.assertEqual(flags, ["observed_pair", "no_matching_pair_in_window", "no_normalized_record",
                                 "no_matching_pair_in_window", "unpaired_evidence"])

    def test_positions_across_files_partitions_bad_rows_and_multiple_matches(self):
        path = self.root / 'input "one".ndjson'
        path.write_text('\n{"key":"skip"}\nbroken\n' + '{"key":"hit"}\n' * 100000)
        csvfile = self.root / 'two.csv'
        csvfile.write_text('key,text\nbad\nhit,"first\nline"\n')
        args = ["--with-source", "--skip-invalid", "-s", "key", "-w", "key=hit", path, csvfile]
        result = events("-j", 4, *args)
        self.assertEqual(len(result), 100001)
        for i in [0, 1000, 30000, 80000, 99999]:
            self.assertEqual(result[i], {"event":{"key":"hit"},
                                         "source":{"path":str(path),"record":i+4,"row":i+3}})
        self.assertEqual(result[-1]["source"], {"path":str(csvfile),"record":2,"row":100004})
        rules = ROOT / "examples/rules/process.yml"
        sample = ROOT / "examples/processes.ndjson"
        hits = events("sigma", "-r", rules, "-r", rules, "--with-source", "-s", "User", sample)
        self.assertEqual([x["source"] for x in hits], [{"path":str(sample),"record":4,"row":4}] * 2)
        run_cli("count", "--with-source", expect=2)

    def test_bucket_utc_boundaries(self):
        args = ["--bucket", "1m", "--group-by", "host", "--time", "t"]
        rows = [{"host":"a","t":t} for t in (59, 60, "1970-01-01T01:00:40+01:00")]
        self.assertEqual(events(*args, data=ndjson(rows)), [
            {"group":{"bucket":"1970-01-01T00:00:00Z","host":"a"},"count":2},
            {"group":{"bucket":"1970-01-01T00:01:00Z","host":"a"},"count":1}])
        run_cli("--bucket", "1m", data="{}", expect=2)
        r = run_cli("--bucket", "1m", "--skip-invalid", data="{}")
        self.assertEqual(json.loads(r.stderr)["invalid"], 1)

    @unittest.skipUnless((ROOT / ".venv/bin/python").exists(), "optional readers are not installed")
    def test_native_parquet_counts_match_python_and_arrow(self):
        try:
            import pyarrow as pa
            import pyarrow.parquet as pq
        except ImportError:
            self.skipTest("PyArrow required to generate independent Parquet fixtures")
        rows = [{"code": None if i % 11 == 0 else i % 7, "n": i - 2500,
                 "name": None if i % 13 == 0 else ("lab" if i % 3 == 0 else "demo")}
                for i in range(5003)]
        table = pa.Table.from_pylist(rows)
        expected = sum(r["code"] == 2 and r["name"] == "lab" and r["n"] > -30 for r in rows)
        for codec in ("snappy", "zstd", "gzip", "none"):
            for dictionary in (True, False):
                path = self.root / f"{codec}-{dictionary}.parquet"
                pq.write_table(table, path, row_group_size=317, use_dictionary=dictionary,
                               data_page_version="2.0" if dictionary else "1.0", compression=codec)
                args = ["count", "-w", "code=2 and name=lab and n > -30", "--stats", path]
                native = run_cli(*args, "--parquet-mode", "native")
                self.assertEqual(json.loads(native.stdout)["count"], expected)
                self.assertEqual(json.loads(native.stderr)["native_parquet_files"], 1)
                full = run_cli(*args, "--parquet-mode", "rows")
                self.assertEqual(json.loads(full.stderr)["adapter_files"], 1)
                self.assertEqual(native.stdout, full.stdout)
                self.assertEqual(events("query", "SELECT count(*) FROM logs", path),
                                 [{"count": len(rows)}])
        run_cli("count", "--parquet-mode", "native", "-w", "code=2 or name=lab", path, expect=2)

    @unittest.skipUnless((ROOT / ".venv/bin/python").exists(), "optional readers are not installed")
    def test_real_parquet_multi_group_and_evtx_mapping(self):
        try:
            import pyarrow as pa
            import pyarrow.parquet as pq
        except ImportError:
            self.skipTest("run make formats and use .venv/bin/python")
        source = self.root / "with spaces.parquet"
        when = dt.datetime(2025, 1, 2, 3, 4, tzinfo=dt.timezone.utc)
        rows = [{"seq": n, "payload": {"event": n % 17}, "at": when,
                 "name": None if n == 0 else "demo"} for n in range(20000)]
        pq.write_table(pa.Table.from_pylist(rows), source, row_group_size=1024, compression="zstd")
        actual = events("scan", "-w", "payload.event=0", "-s", "seq,at,name", source)
        self.assertEqual(actual, [{"seq": r["seq"], "at": when.isoformat(), "name": r["name"]}
                                  for r in rows if r["payload"]["event"] == 0])
        from importlib.util import module_from_spec, spec_from_file_location
        spec = spec_from_file_location("evtx_reference", ROOT / "bench/evtx_reference.py")
        module = module_from_spec(spec)
        spec.loader.exec_module(module)
        record = {"event_record_id": 1, "timestamp":"2026-03-01T10:00:00Z UTC",
                  "data":json.dumps({"Event":{"System":{"EventID":4688, "Channel":"Security",
                  "Computer":"lab"}, "EventData":{"NewProcessId":"0x20","ProcessId":"0x10",
                  "NewProcessName":r"C:\Lab\tool.exe","EventID":0}}})}
        mapped = module.windows_record(record)
        self.assertEqual(mapped["EventID"], 4688)
        self.assertEqual(mapped["Event"]["EventData"]["EventID"], 0)
        self.assertEqual(mapped["logsource"]["category"], "process_creation")
        self.assertEqual(events("tree", data=json.dumps(mapped))[0]["ppid"], "16")
        for channel, eid, payload, field, value in [
            ("Microsoft-Windows-Windows Defender/Operational", 5007,
             {"EventData": {"New Value": "demo", "Old Value": "previous"}}, "NewValue", "demo"),
            ("Microsoft-Windows-WMI-Activity/Operational", 5858,
             {"UserData":{"Operation_ClientFailure":{"Operation":"test"}}}, "Operation", "test"),
        ]:
            envelope = {"System":{"Channel": channel, "EventID": eid}, **payload}
            mapped = module.windows_record(dict(record, data=json.dumps({"Event": envelope})))
            self.assertEqual(mapped["Event"], envelope)
            self.assertEqual(mapped[field], value)
        registry = module.windows_source("Microsoft-Windows-Sysmon/Operational", 12,
                                         {"EventType": "DeleteKey"})
        self.assertEqual(registry["category"], ["registry_delete", "registry_event"])
        self.assertNotIn("category", module.windows_source("Other", 12, {"EventType": "DeleteKey"}))
        for ext in (".evtx", ".parquet"):
            bad = self.root / ("bad" + ext)
            bad.write_bytes(b"corrupt")
            dest = self.root / "must-not-exist"
            run_cli("count", "-o", dest, bad, expect=2)
            self.assertFalse(dest.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
