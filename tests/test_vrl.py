"""Black-box VRL tests. Run with make verify-vrl, including optional local readers."""
from __future__ import annotations

import json
import os
from pathlib import Path
import random
import selectors
import shutil
import subprocess
import tempfile
import unittest

from test_cli import CLI, ROOT, events, ndjson, run_cli

EXAMPLES = ROOT / "examples"
VRL = EXAMPLES / "vrl"
AUTH = ["-i", "raw", "--vrl", VRL / "auth.vrl", VRL / "auth.log"]
PROCESSES = ["--vrl", VRL / "process.vrl", VRL / "process.ndjson"]


class Vrl(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)

    def script(self, code, name="normalize.vrl"):
        path = self.work / name
        path.write_text(code, encoding="utf-8")
        return path

    def test_profile_after_remap_filter_where_and_time(self):
        remap = '.http.status = to_int!(del(.code))\n.at = del(.clock)'
        predicate = '.http.status == 401 || .http.status == 503'
        program = self.script(remap)
        gate = self.script(predicate, "filter.vrl")
        rows = [{"code": value, "clock": i} for i, value in enumerate(["401", "401", "503", "200", "bad", "401"])]
        args = ["profile", "-f", "json", "--where", "http.status<500", "--time", "at", "--since", 1,
                "--until", 5, "--stats"]
        run_cli(*args, "--vrl", program, data=ndjson(rows), expect=2)
        results = []
        for flags in (["--vrl", program, "--vrl-filter", gate],
                      ["--vrl-expr", remap, "--vrl-filter-expr", predicate, "--vrl-mode", "runtime"]):
            result = run_cli(*args, *flags, "--skip-invalid", data=ndjson(rows))
            results.append(result.stdout)
            stats = json.loads(result.stderr)
            self.assertEqual((stats["vrl_input"], stats["vrl_errors"], stats["vrl_filtered"],
                              stats["invalid"], stats["rows_profiled"]), (6, 1, 1, 1, 1))
        expected = run_cli(*args, data='{"at":1,"http":{"status":401}}').stdout
        self.assertEqual(results, [expected, expected])

    def test_profile_native_vrl_filter_matches_runtime(self):
        rows = ndjson([{"service": service, "bytes": n} for n, service in enumerate(["auth", "web", "auth"])])
        args = ["profile", "-f", "json", "--stats", "--vrl-filter-expr", '.service == "auth"']
        auto, runtime = [run_cli(*args, "--vrl-mode", mode, data=rows) for mode in ("auto", "runtime")]
        self.assertEqual(auto.stdout, runtime.stdout)
        self.assertEqual(json.loads(auto.stdout)["events"], 2)
        self.assertEqual(json.loads(auto.stderr)["vrl_native"], 3)
        self.assertEqual(json.loads(runtime.stderr)["vrl_native"], 0)

    def test_bulk_check_accepts_piped_stdin_and_directory_symlink(self):
        program = self.script(".tag = 1")
        alias = self.work / "alias"
        alias.symlink_to(self.work)
        auth = VRL / "auth.vrl"
        rows = events("vrl-check", auth, "/dev/stdin", alias, data=".ok = true\n")
        self.assertEqual([row["file"] for row in rows], [str(auth), "/dev/stdin", str(alias / program.name)])
        self.assertTrue(all(row["valid"] for row in rows))
        self.assertEqual(rows[1]["writes"], [".ok"])

    def test_explicit_symlink_to_rule_directory(self):
        pack = self.work / "pack"
        pack.mkdir()
        (pack / "watch.vrl").write_text('.event == "failure"\n')
        (pack / "loop").symlink_to(pack)
        alias = self.work / "alias"
        alias.symlink_to(pack)
        for mode in ("auto", "runtime"):
            rows = events("vrl", "-r", alias, "--vrl-mode", mode, EXAMPLES / "auth.ndjson")
            self.assertEqual([r["rule_id"] for r in rows], [str(alias / "watch.vrl")] * 3)

    def test_profile_preserves_post_remap_numeric_tokens(self):
        data = "\n".join('{"n":' + token + '}' for token in ("-0", "0", "1.00", "1e0", "9007199254740993"))
        args = ["profile", "-f", "json"]
        original = run_cli(*args, data=data).stdout
        self.assertEqual(json.loads(original)["fields"][0]["distinct_count"], 5)
        for mode in ("auto", "runtime"):
            gate = ["--vrl-filter-expr", "exists(.n)", "--vrl-mode", mode]
            self.assertEqual(run_cli(*args, *gate, data=data).stdout, original)
            remap = ["--vrl-expr", ".copy = .n", *gate]
            mapped = run_cli("scan", *remap, data=data).stdout
            expected = run_cli(*args, data=mapped).stdout
            self.assertEqual(run_cli(*args, *remap, data=data).stdout, expected)
            self.assertIn(b'"value":9007199254740993', expected)
            self.assertNotIn(b'"value":1e0', expected)

    def test_blooddb_portable_pack_identity(self):
        source = EXAMPLES / "auth.ndjson"
        packs = [self.work / folder for folder in ("before", "after")]
        for path in packs:
            (path / "sub").mkdir(parents=True)
            for entry in ("watch.vrl", "sub/watch.vrl"):
                (path / entry).write_text('.event == "failure"\n')
        before, after = packs
        args = ["vrl", "-f", "blooddb", "-r"]
        rows = events(*args, before, source)
        self.assertEqual(len(rows), 6)
        self.assertEqual({row["rule_id"] for row in rows}, {"watch.vrl", "sub/watch.vrl"})
        self.assertEqual(rows, events(*args, str(after) + "/", "-j", 3, source))
        flat = [row for row in rows if row["rule_id"] == "watch.vrl"]
        self.assertEqual(flat, events(*args, after / "watch.vrl", source))
        self.assertEqual(flat, events(*args, before / "sub/watch.vrl", source))
        self.assertEqual(events("vrl", "-r", after / "watch.vrl", source)[0]["rule_id"],
                         str(after / "watch.vrl"))
        p = run_cli(*args, before / "watch.vrl", "-r", after / "watch.vrl", source, expect=2)
        self.assertIn(b"duplicate BloodDB VRL rule ID", p.stderr)

    def test_rule_directory_order_evidence_and_native_parity(self):
        opts = ["vrl", "-r", VRL / "rules", "--with-source", "--select", "user,event", "--stats"]
        expected = [(1, "auth-failure"), (1, "watched-login"),
                    (2, "auth-failure"), (2, "watched-login"),
                    (4, "auth-failure"), (4, "watched-login"),
                    (5, "watched-login"), (6, "watched-login")]
        for args, native in [([EXAMPLES / "auth.ndjson"], 6),
                             (["--vrl-mode", "runtime", EXAMPLES / "auth.ndjson"], 0),
                             (AUTH, 0)]:
            p = run_cli(*opts, *args, "-f", "json")
            hits, stats = json.loads(p.stdout), json.loads(p.stderr)
            self.assertEqual([(h["source"]["row"], Path(h["rule_id"]).stem) for h in hits], expected)
            self.assertTrue(all(h["type"] == "vrl" and set(h["event"]) == {"user", "event"}
                                and h["source"]["record"] == h["source"]["row"] for h in hits))
            self.assertEqual((stats["rows"], stats["matched"], stats["detections"], stats["vrl_rules"],
                              stats["vrl_native"], stats["vrl_rule_aborts"]), (6, 5, 8, 2, native, 0))
        p = run_cli(*opts, *AUTH, "--limit", 1, "-f", "html")
        self.assertIn(b"VRL matches", p.stdout)
        self.assertIn(b"auth-failure.vrl", p.stdout)
        self.assertNotIn(b"watched-login.vrl", p.stdout)
        self.assertEqual(json.loads(p.stderr)["detections"], 8)

    def test_rule_directory_diagnostics_and_before_input(self):
        (self.work / "nested").mkdir()
        valid = self.script('.a == "x"', "nested/good.vrl")
        (self.work / "linked.vrl").symlink_to(valid)
        self.script('broken(', "notes.txt")
        self.script(".a = 1\ntrue", "write.vrl")
        self.script("%meta = 1\nfalse", "metadata.vrl")
        self.script("1", "number.vrl")
        proc = run_cli("vrl-check", "-r", self.work, expect=2)
        reports = list(map(json.loads, proc.stdout.splitlines()))
        self.assertEqual([Path(r["file"]).name for r in reports],
                         ["metadata.vrl", "good.vrl", "number.vrl", "write.vrl"])
        self.assertEqual([r["role"] for r in reports], ["rule"] * 4)
        self.assertTrue(reports[1]["native_eligible"])
        self.assertEqual(json.loads(proc.stderr), {"files": 4, "compiled": 1, "rejected_files": 3})
        failed = run_cli("vrl", "-r", self.work, "--skip-invalid", "no-input.ndjson", expect=2)
        self.assertIn(b"metadata.vrl", failed.stderr)
        self.assertNotIn(b"no-input.ndjson", failed.stderr)
        failed = run_cli("vrl", "-r", valid.parent, "-r", valid, expect=2)
        self.assertIn(b"duplicate VRL rule", failed.stderr)

    def test_rule_abort_is_local_and_errors_discard_all_hits_for_row(self):
        self.script("true", "first.vrl")
        self.script("if .skip == true { abort }\n.pass", "second.vrl")
        self.script("true", "third.vrl")
        rows = ndjson([{"id": 1, "pass": True}, {"id": 2, "pass": "private-value"},
                       {"id": 3, "skip": True}, {"id": 4, "pass": False}])
        args = ["vrl", "-r", self.work, "--stats", "--with-source", "-s", "id"]
        out = self.work / "invalid.json"
        failed = run_cli(*args, "-o", out, data=rows, expect=2)
        self.assertFalse(out.exists())
        self.assertIn(b"second.vrl", failed.stderr)
        self.assertNotIn(b"private-value", failed.stderr)
        proc = run_cli(*args, "--skip-invalid", data=rows)
        hits = [(h["source"]["row"], Path(h["rule_id"]).stem) for h in map(json.loads, proc.stdout.splitlines())]
        self.assertEqual(hits, [(1, "first"), (1, "second"), (1, "third"), (3, "first"),
                                (3, "third"), (4, "first"), (4, "third")])
        stats = json.loads(proc.stderr)
        self.assertEqual((stats["vrl_aborted"], stats["vrl_rule_aborts"], stats["vrl_errors"],
                          stats["invalid"], stats["matched"], stats["detections"]), (0, 1, 1, 1, 3, 7))
        selected = run_cli(*args, "-w", "id!=2", data=rows)
        self.assertEqual(proc.stdout, selected.stdout)
        self.assertEqual(json.loads(selected.stderr)["vrl_errors"], 0)

    def test_rule_context_survives_time_filter_and_typed_remap(self):
        detector = self.script('is_timestamp(.timestamp) && %origin == .id && to_int!(.code) == 42')
        remap = '%origin = .id\n.timestamp = parse_timestamp!(del(.ts), format: "%+")'
        rows = ndjson([{"id": i, "code": code, "ts": f"2026-03-01T10:00:0{i}Z"} for i, code in
                       enumerate(["bad", "bad", "42", "bad", "42", "bad"])])
        proc = run_cli("vrl", "-r", detector, "--vrl-expr", remap, "--vrl-filter-expr", ".id != 1",
                       "--since", "2026-03-01T10:00:01Z", "--until", "2026-03-01T10:00:05Z",
                       "--where", "id!=3", "-s", "id", "--stats", data=rows)
        self.assertEqual([h["event"] for h in map(json.loads, proc.stdout.splitlines())], [{"id": 2}, {"id": 4}])
        self.assertEqual(json.loads(proc.stderr)["vrl_filtered"], 1)

    def test_rule_mixed_fallback_multiple_batches_and_files(self):
        first = self.script(".flag == true", "a.vrl")
        second = self.script('.name == "bob" && .flag != false', "b.vrl")
        rows = [{"id": i, "name": "bob" if i % 3 == 0 else "eve", "flag": i % 2 == 0,
                 "padding": "x" * 160, "value": 1.0 if i % 5 == 0 else 1} for i in range(6100)]
        path = self.work / "rows.ndjson"
        path.write_text(ndjson(rows) + "\n")
        args = ["vrl", "-r", second, "-r", first, "--with-source", "--stats", "-s", "id", path, path]
        expected = [(idx + 1, idx % len(rows) + 1, rule.name)
                    for idx, row in enumerate(rows + rows) for rule in (second, first)
                    if row["flag"] and (rule == first or row["name"] == "bob")]
        for jobs, mode in [(1, "auto"), (4, "auto"), (4, "runtime")]:
            p = run_cli(*args, "--vrl-mode", mode, "-j", jobs)
            stats = json.loads(p.stderr)
            self.assertGreater(stats["batches"], 2)
            self.assertEqual(stats["vrl_native"], 0 if mode == "runtime" else 9760)
            self.assertEqual([(h["source"]["row"], h["source"]["record"], Path(h["rule_id"]).name)
                              for h in map(json.loads, p.stdout.splitlines())], expected)

    def test_check_files_and_errors_before_input(self):
        good = self.script(".result = to_int!(.code)")
        bad = self.script('# warning\n.x = parse_json(.line)', "invalid.vrl")
        read = self.script('.result == 12', "valid filter.vrl")
        result = run_cli("vrl-check", good, bad, "--vrl-filter", read, expect=2)
        reports = list(map(json.loads, result.stdout.splitlines()))
        self.assertEqual([r["valid"] for r in reports], [True, False, True])
        self.assertEqual(reports[0]["reads"], [".code"])
        self.assertEqual(reports[0]["writes"], [".result"])
        self.assertEqual(reports[1]["errors"][0]["line"], 2)
        self.assertEqual(reports[1]["errors"][0]["code"], 103)
        self.assertEqual(reports[2]["role"], "filter")
        self.assertEqual(json.loads(result.stderr), {"files": 3, "compiled": 2, "rejected_files": 1})
        out = self.work / "result"
        failed = run_cli("--vrl", bad, "--skip-invalid", self.work / "missing", "-o", out, expect=2)
        self.assertIn(b"invalid.vrl", failed.stderr)
        self.assertNotIn(b"missing", failed.stderr)
        self.assertFalse(out.exists())

    def test_inline_stages_and_predicate(self):
        middle = self.script(".code = to_int!(del(.label))")
        flags = ["--vrl-filter-expr", ".code == 11", "--vrl-expr", ".label = .n", "--vrl", middle,
                 "--vrl-expr", ".code = int!(.code) + 1", "-s", "code"]
        self.assertEqual(events(*flags, data='{"n":"9"}\n{"n":"10"}'), [{"code": 11}])
        report = events("vrl-check", "--vrl-expr", ".n = 2", "--vrl-filter-expr", ".n == 2")
        self.assertEqual([r["role"] for r in report], ["remap", "filter"])
        self.assertTrue(report[1]["native_eligible"])
        self.assertNotIn("predicate_code", report[1])
        run_cli("--vrl-filter-expr", "true", "--vrl-filter", middle, expect=2)
        run_cli("--vrl-expr", "", expect=2)
        run_cli("vrl-check", "--vrl-expr", "true", "--vrl-timezone", "UTC", "--vrl-timezone", "UTC", expect=2)

    def test_stream_before_eof_and_no_implicit_recompile(self):
        program = self.script('.who = downcase!(.message)\ndel(.message)')
        with subprocess.Popen([CLI, "-i", "raw", "--vrl", program, "--stats"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(p.stdout, selectors.EVENT_READ)
                    for event in ("ALICE", "BOBÉ"):
                        p.stdin.write((event + "\n").encode())
                        p.stdin.flush()
                        self.assertTrue(selector.select(timeout=6), "VRL blocked until EOF")
                        self.assertEqual(json.loads(p.stdout.readline()), {"who": event.lower()})
                        # The second event must use the already compiled program.
                        program.write_text(".this = invalid(")
                p.stdin.close()
                self.assertEqual(p.wait(timeout=6), 0)
                self.assertEqual(json.load(p.stderr)["vrl_input"], 2)
            finally:
                if p.poll() is None:
                    p.kill()

    def test_bulk_check_handles_bom_missing_and_invalid_files(self):
        sub = self.work / "nested"
        sub.mkdir()
        (sub / "broken.vrl").write_bytes(b"\xff")
        valid = self.script("\ufeff.tag = 123\n", "a.vrl")
        self.script(".n = parse_json(.x)", "bad.vrl")
        self.script("INVALID", "skip.txt")
        (self.work / "linked.vrl").symlink_to(valid)
        result = run_cli("vrl-check", self.work, self.work / "missing", "--vrl-expr", ".ok = true", expect=2)
        rows = list(map(json.loads, result.stdout.splitlines()))
        self.assertEqual([Path(r["file"]).name for r in rows[:4]], ["a.vrl", "bad.vrl", "broken.vrl", "missing"])
        self.assertEqual([r["valid"] for r in rows], [True, False, False, False, True])
        self.assertEqual(json.loads(result.stderr), {"files": 5, "compiled": 2, "rejected_files": 3})
        self.assertEqual(events("--vrl", valid, data="{}"), [{"tag": 123}])

    def test_filters_read_only_typed_and_isolated(self):
        for code in ["del(.field)\ntrue", ".field = 1\ntrue", '"false"', "log(.secret)\ntrue"]:
            with self.subTest(code=code):
                report = run_cli("vrl-check", "--vrl-filter", self.script(code), expect=2)
                self.assertFalse(json.loads(report.stdout)["valid"])
        f = self.script(".keep")
        raw = b'{ "keep":true,"id":2.20 }\n{"keep":false}\n{"keep":1}\n{}\n'
        r = run_cli("--vrl-filter", f, "--skip-invalid", "--stats", data=raw)
        self.assertEqual(r.stdout, raw.splitlines(keepends=True)[0])
        stats = json.loads(r.stderr)
        self.assertEqual((stats["vrl_input"], stats["vrl_filtered"], stats["vrl_errors"]), (4, 1, 2))

    def test_differential_native_conditions(self):
        rng = random.Random(4901)
        values = [None, False, True, 0, 1, 42, -7, 2**53 + 1, 2**63 - 1, 2**63,
                  "1", "x", "Zoë", "a\tb", 'q"uote', "☕", "1.0", "💡", "s\\e", 1.0, -0.5,
                  [], [42], {"x": 1}, {"x": "x"}]
        rows = [{"id": i, "n.x": "x", "n": {"x": rng.choice(values)}, "x": rng.choice(values)}
                for i in range(1500)] + [{}, {"x": None}, {"n": None}, {"n.x": 42}]
        raw = ndjson(rows) + '\n' + '\n'.join([
            r'{"x":1e0}', '{"x":1E0}', '{"x":-0}', r'{"x":"\u0041"}', r'{"x":"\ud800"}',
            '{"x":1,"x":"x"}', '{"x":1e999}', '{"x":1,"deep":' + '[' * 127 + '0' + ']' * 127 + '}',
        ])
        # A pipe can split the same bytes across a different number of reads
        # on each run. Give both plans the same file so even batch stats can
        # be compared and the three-way parallel partition is exercised.
        source = self.work / "conditions.ndjson"
        source.write_text(raw, encoding="utf-8")
        for expr in [
            '.x == null', '.x != null', 'exists(.x)', '!exists(.x)', '.x == true', '.x != false',
            '.x == 0', '.x == 1', '.x == -7', '.x == 9007199254740991', '.x == "Zoë"',
            r'.x == "a\tb"', ".x == s'1'", '.n.x == null', '.n.x == 42', '."n.x" == "x"',
            'exists(.n.x) && (.n.x == 1 || .n.x == 42)', '!(.n == null) && .x != false',
            '(.x == "x" || .x == 1) && (exists(.n.x) || .n == null)',
        ]:
            with self.subTest(expr=expr):
                args = ["--vrl-filter", self.script(expr), "--skip-invalid", "--stats", "--with-source",
                        "-s", "id", "-j", 3]
                fast = run_cli(*args, source)
                plain = run_cli(*args, "--vrl-mode", "runtime", source)
                self.assertEqual(fast.stdout, plain.stdout)
                stats, ref = json.loads(fast.stderr), json.loads(plain.stderr)
                native = stats.pop("vrl_native")
                self.assertGreater(native, 0)
                self.assertLess(native, stats["vrl_input"])
                self.assertEqual(ref.pop("vrl_native"), 0)
                self.assertEqual(stats["max_partitions"], 3)
                self.assertEqual(stats, ref)

    def test_native_fallback_unsupported_expression_or_prior_remap(self):
        raw = '{"x":[1,2],"n":1}'
        for expr in ['exists(.x[0])', '.n == 9007199254740992', '.n == 1.0', 'x = .n\nx == 1',
                     'is_integer(.n)', 'if .x == null { abort }\ntrue']:
            with self.subTest(expr=expr):
                predicate = self.script(expr)
                meta = events("vrl-check", "--vrl-filter", predicate)
                self.assertFalse(meta[0]["native_eligible"])
                r = run_cli("--vrl-filter", predicate, "--stats", data=raw)
                self.assertEqual(json.loads(r.stderr)["vrl_native"], 0)
        r = run_cli("--vrl-filter", self.script(".n == 2"), "--vrl", self.script(".n = 2", "a.vrl"),
                    "--stats", data=raw)
        self.assertEqual(json.loads(r.stderr)["vrl_native"], 0)
        self.assertEqual(json.loads(r.stdout)["n"], 2)

    def test_pipeline_abort_failure_and_source_identity(self):
        first = self.script('''if .ignore == true { abort }
.id = to_int!(.id)
.user = downcase!(.name)
del(.name)''')
        second = self.script('.id = int!(.id) + 10', "second.vrl")
        predicate = self.script('.user == "zoë"', "only.vrl")
        raw = '\n{"id":"11","name":"ZOË"}\n{"ignore":true}\nnot-json\n{"id":"x"}\n'
        a = self.work / "file one.ndjson"
        a.write_text(raw, encoding="utf-8")
        b = self.work / "empty.ndjson"
        b.write_text("\n")
        c = '{"id":"8","name":"Bob"}\n\n{"id":"10","name":"Zoë"}'
        r = run_cli("--vrl-filter", predicate, "--vrl", first, "--vrl", second, "--skip-invalid",
                    "--stats", "--with-source", a, b, "-", data=c)
        self.assertEqual(list(map(json.loads, r.stdout.splitlines())), [
            {"source": {"path": str(a), "record": 2, "row": 1}, "event": {"user": "zoë", "id": 21}},
            {"source": {"path": "-", "record": 3, "row": 6}, "event": {"user": "zoë", "id": 20}},
        ])
        s = json.loads(r.stderr)
        self.assertEqual([s[k] for k in ("rows", "vrl_input", "vrl_aborted", "vrl_filtered",
                                        "vrl_errors", "invalid", "matched")], [6, 5, 1, 1, 1, 2, 2])

    def test_strict_error_atomic_export_after_earlier_batches(self):
        f = self.script('.transient = .value\n.n = to_int!(.value)')
        path = self.work / "rows.ndjson"
        path.write_bytes(b'{"value":"200","more":"' + b'x' * 1100000 +
                         b'"}\n\n{"value":"PRIVATE-NUMBER"}\n')
        output = self.work / "result.json"
        before = set(self.work.iterdir())
        p = run_cli("-j", 3, "--vrl", f, "-o", output, "-f", "json", "--limit", 1, path, expect=2)
        self.assertEqual(set(self.work.iterdir()), before)
        self.assertIn(b"rows.ndjson:3:", p.stderr)
        self.assertIn(b"normalize.vrl:2:", p.stderr)
        self.assertNotIn(b"PRIVATE-NUMBER", p.stderr)
        self.assertEqual(p.stdout, b"")
        run_cli("--vrl", f, "-o", output, "-s", "n", "-f", "json", "--skip-invalid", path)
        self.assertEqual(json.loads(output.read_bytes()), [{"n": 200}])
        run_cli("--vrl", f, "-o", output, path, expect=2)
        self.assertEqual(json.loads(output.read_bytes()), [{"n": 200}])

    def test_group_query_time_ranges_and_html(self):
        self.assertEqual(events(*AUTH), events(EXAMPLES / "auth.ndjson"))
        self.assertEqual(events("query", 'SELECT user, count(*) FROM logs WHERE event = "failure" GROUP BY user',
                                *AUTH), [{"user": "alex", "count": 3}])
        self.assertEqual(events("--group-by", "user", "--where", "event=failure", *AUTH),
                         [{"group": {"user": "alex"}, "count": 3}])
        a = ["--bucket", "1m", "--since", "2026-03-01T10:00:01Z", "--until", "2026-03-01T10:00:04Z"]
        self.assertEqual(events(*a, *AUTH), events(*a, EXAMPLES / "auth.ndjson"))
        f = self.script('.name = "<script>attacker()</script>"\ndel(.message)')
        html = run_cli("-i", "raw", "--vrl", f, "-f", "html", data="SECRET").stdout
        self.assertIn(b"&lt;script&gt;attacker()&lt;/script&gt;", html)
        self.assertNotIn(b"<script>", html)
        self.assertNotIn(b"SECRET", html)

    def test_sigma_and_windows_after_raw_normalization(self):
        corr = EXAMPLES / "correlation"
        sigma = ["sigma", "--strict-source", "-r", corr / "auth.yml"]
        rule = events(*sigma, "--with-source", *AUTH, "--vrl-filter", VRL / "failures.vrl")
        self.assertEqual([r["source"]["row"] for r in rule], [1, 2, 4])
        self.assertTrue(all(r["source_verified"] and "message" not in r["event"] for r in rule))
        for args, pair in [
            ([*sigma, "--correlation", corr / "sequence.yml"], (4, 5)),
            ([*sigma, "--correlation", corr / "count.yml"], (1, 4)),
            (["correlate", "--first", "event=failure", "--then", "event=success",
              "--by", "host,user", "--within", "5m"], (4, 5)),
        ]:
            with self.subTest(args=args):
                hits = events(*args, *AUTH)
                self.assertEqual(hits, events(*args, EXAMPLES / "auth.ndjson"))
                self.assertEqual([(h["first_row"], h["last_row"]) for h in hits], [pair])

    def test_process_lineage_and_sigma_on_nested_payloads(self):
        source = EXAMPLES / "processes.ndjson"
        self.assertEqual(events("tree", *PROCESSES), events("tree", source))
        self.assertEqual(run_cli("tree", "-f", "tree", *PROCESSES).stdout,
                         run_cli("tree", "-f", "tree", source).stdout)
        hits = events("sigma", "-r", EXAMPLES / "rules", "--strict-source", "--with-source",
                      "-s", "ProcessId,Image", *PROCESSES)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["source"]["record"], 4)
        self.assertEqual(hits[0]["event"], {"ProcessId": 41, "Image": r"C:\Lab\report.exe"})

    def test_timezone_nanoseconds_and_nested_json(self):
        a = self.script('.t = parse_timestamp!(.ts, format: "%F %T%.f")\n%tag = .host')
        b = self.script('.typed = is_timestamp(.t)\n.seen = %tag', "b.vrl")
        raw = '{"ts":"2026-03-01 03:00:00.123456789","host":"a"}\n{"ts":"2026-03-01 03:00:01"}'
        mapped = events("--vrl", a, "--vrl", b, "--vrl-timezone", "Europe/Moscow",
                        "-s", "typed,t,seen", data=raw)
        self.assertEqual(mapped, [
            {"typed": True, "t": "2026-03-01T00:00:00.123456789Z", "seen": "a"},
            {"typed": True, "t": "2026-03-01T00:00:01Z", "seen": None},
        ])
        run_cli("--vrl", a, "--vrl-timezone", "Invalid/Zone", expect=2)

    def test_audit_assembly_precedes_vrl_and_sigma(self):
        rule = self.work / "audit.yml"
        rule.write_text("title: Normalized argument\nlogsource: {product: linux}\n"
                        "detection:\n  sel: {argument: 'sample file'}\n  condition: sel\n")
        remap = '.argument = .argv[1]\n.logsource = {"product": "linux"}'
        got = events("sigma", "-r", rule, "--vrl-expr", remap, "--strict-source",
                     "--with-source", "-s", "argument,pid", EXAMPLES / "arm64.audit")
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["source"]["record"], 1)
        self.assertEqual(got[0]["event"], {"argument": "sample file", "pid": "27"})

    def test_csv_json_syslog_and_auditd(self):
        cases = [
            ("csv", 'a,b\n"4","x\ny"\n', '.n = to_int!(.a)\n.text = .b', {"n": 4, "text": "x\ny"}),
            ("json", '[\n{"n":1, "list":[{"text":"☕"}]}\n]', '.text = .list[0].text', {"n": 1, "text": "☕"}),
            ("syslog", '<34>Oct  9 10:11:12 edge sshd[237]: test\n',
             '.n = to_int!(.pid)\n.text = upcase!(.host)', {"n": 237, "text": "EDGE"}),
            ("auditd", 'type=SYSCALL msg=audit(1710000000.017:123): pid=27 exe="/bin/echo"\n',
             '.n = .serial\n.text = .exe', {"n": 123, "text": "/bin/echo"}),
        ]
        for kind, raw, code, expected in cases:
            with self.subTest(kind=kind):
                path = self.script(code)
                self.assertEqual(events("-i", kind, "--vrl", path, "-s", "n,text", data=raw), [expected])

    def test_utf8_large_records_and_capped_results(self):
        f = self.script('.other = .s')
        raw = ndjson([{"s": "abc"}, {"s": "a" * 4300000}, {"s": "☕"}])
        result = run_cli("--vrl", f, "--skip-invalid", "-s", "other", data=raw)
        self.assertEqual(list(map(json.loads, result.stdout.splitlines())), [{"other": "abc"}, {"other": "☕"}])
        self.assertEqual(json.loads(result.stderr)["vrl_errors"], 1)
        self.assertIn(b"8 MiB", run_cli("--vrl", f, data=raw, expect=2).stderr)
        line = "  line1\t☕\n\n\"a\"\r\n".encode()
        raw = b'\xef\xbb\xbf' + line + b'\xff\nfinal'
        self.assertEqual(events("-i", "raw", "--vrl", self.script(".s = del(.message)"),
                                "--skip-invalid", data=raw), [{"s": "  line1\t☕"}, {"s": '"a"'}, {"s": "final"}])

    def test_parallel_reduction_and_skips_crossing_batch_boundaries(self):
        path = self.work / "large.ndjson"
        f = self.script('if .discard == true { abort }\n.n = to_int!(.value)\n.user = downcase!(.user)')
        rows = [{"value": str(i) if i % 19 else "bad", "user": "BÖB", "discard": i % 13 == 0}
                for i in range(50001)]
        path.write_text(ndjson(rows), encoding="utf-8")
        expected = [i for i in range(50001) if i % 13 and i % 19 and i >= 17000]
        for j in (1, 4, 9):
            result = run_cli("--vrl", f, "-j", j, "--skip-invalid", "--stats", "--with-source",
                             "-w", "n>=17000 and user=böb", "-s", "n", path)
            out = list(map(json.loads, result.stdout.splitlines()))
            self.assertEqual([r["event"]["n"] for r in out], expected)
            self.assertEqual([r["source"]["row"] for r in out], [v + 1 for v in expected])
            self.assertTrue(all(r["source"]["row"] == r["source"]["record"] for r in out))
            s = json.loads(result.stderr)
            self.assertEqual(s["vrl_input"], len(rows))
            self.assertEqual(s["vrl_aborted"], sum(r["discard"] for r in rows))
            self.assertEqual(s["vrl_errors"], sum(r["value"] == "bad" and not r["discard"] for r in rows))
            self.assertEqual(s["max_partitions"], j)
            self.assertGreater(s["batches"], 2)

    def test_parquet_count_never_bypasses_vrl(self):
        try:
            import pyarrow as pa
            import pyarrow.parquet as pq
        except ImportError:
            self.skipTest("make formats required for Parquet")
        path = self.work / "data.parquet"
        pq.write_table(pa.table({"id": range(20)}), path, row_group_size=3)
        f = self.script("if .id == 1 { abort }\n.n = int!(.id) + 5")
        p = run_cli("count", "--vrl", f, "--stats", path)
        stats = json.loads(p.stderr)
        self.assertEqual(json.loads(p.stdout), {"count": 19})
        self.assertEqual((stats["adapter_files"], stats["native_parquet_files"], stats["vrl_input"]), (1, 0, 20))
        self.assertEqual(events("count", "--vrl", f, "-w", "n>=23", path), [{"count": 2}])
        run_cli("count", "--vrl", f, "--parquet-mode", "native", path, expect=2)
        self.assertEqual(events("count", "--vrl-filter", self.script(".id == 5"), path), [{"count": 1}])

    def test_evtx_after_decoding(self):
        path = Path(os.environ.get("BLOODLOG_TEST_EVTX", ROOT / ".local/example.evtx"))
        if not path.is_file() or not (ROOT / "build/libbloodlog_evtx").is_file():
            self.skipTest("run make evtx and supply a public EVTX fixture via BLOODLOG_TEST_EVTX")
        plain = events("-s", "EventID", path)
        self.assertGreater(len(plain), 0)
        mapped = events("--vrl", self.script(".code = to_string!(.EventID)"), "-s", "code", path)
        self.assertEqual(mapped, [{"code": str(row["EventID"])} for row in plain])

    def test_optional_runtime_and_separate_working_directory(self):
        program = self.script(".value = 42")
        result = subprocess.run([CLI, "--vrl", program], cwd=self.work, input=b"{}",
                                capture_output=True, check=True, timeout=15)
        self.assertEqual(json.loads(result.stdout), {"value": 42})
        (self.work / "build").mkdir()
        binary = self.work / "build/bloodlog"
        shutil.copy2(ROOT / "build/bloodlog", binary)
        local = self.work / "bloodlog"
        shutil.copy2(CLI, local)
        no_plugin = subprocess.run([local, "--vrl", program], input=b"{}", capture_output=True, timeout=15)
        self.assertEqual(no_plugin.returncode, 2)
        self.assertIn(b"make vrl", no_plugin.stderr)
        ordinary = subprocess.run([local, "count"], input=b"{}\n{}", capture_output=True, check=True, timeout=15)
        self.assertEqual(json.loads(ordinary.stdout), {"count": 2})


if __name__ == "__main__":
    unittest.main(verbosity=2)
