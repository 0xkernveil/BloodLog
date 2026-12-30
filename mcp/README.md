# BloodLog MCP server

From a trusted checkout on Linux or Apple Silicon macOS, run `make bootstrap && make`. Use Python 3.10+ and a narrow, trusted read-only snapshot containing logs and rules. No pip dependencies, network listener or credentials are required.

```sh
python3 -I mcp/bloodlog_mcp.py --root "$PWD/examples"
python3 -m unittest tests/test_mcp.py
```

The first command waits for newline-delimited JSON-RPC on stdin. The second runs the subprocess tests separately. The default executable is `build/bloodlog` relative to the checkout. Only the operator can override it with `--binary`.

## Eight read-only tools

| Name | Example arguments |
| --- | --- |
| bloodlog_scan | `{"files":["auth.ndjson"],"where":"event=failure","select":"host,user"}` |
| bloodlog_count | `{"files":["auth.ndjson"],"group_by":"host"}` |
| bloodlog_query | `{"files":["auth.ndjson"],"sql":"SELECT host,count(*),count(DISTINCT user) FROM logs GROUP BY host"}` |
| bloodlog_timeline | `{"files":["auth.ndjson"],"bucket":"5m","group_by":"host"}` |
| bloodlog_profile | `{"files":["auth.ndjson"],"where":"event=failure","max_depth":2,"top_values":3}` |
| bloodlog_sigma_check | `{"rules":["rules/process.yml"]}` |
| bloodlog_sigma_run | `{"rules":["rules/process.yml"],"files":["processes.ndjson"]}` |
| bloodlog_tree | `{"files":["processes.ndjson"]}` |

Successful calls return CLI JSON as text to preserve numeric spelling. Check `isError` before parsing. File suffixes select OTLP JSON (`.otlp` or `.otlp.json`), JSON, CSV, Syslog or auditd, otherwise NDJSON. Set `input` explicitly for raw lines or ambiguous names. Use one format per call. Timeline accepts `time` for a custom timestamp field. For EVTX, Parquet, VRL and file exports use the CLI.

`bloodlog_profile` returns the [profile summary](../docs/cli.md#field-profiles) with one entry per field path. It accepts `files`, optional `input`, `where`, `time`, `since` and `until` strings, and integer options `max_depth`, `max_fields`, `max_distinct`, `max_value_bytes` and `top_values` with the CLI defaults and ranges. If `distinct_truncated` is true the count is a lower bound and only retained values are ranked. Top values include log content.

## OpenTelemetry logs

With the examples root, call `bloodlog_scan` with `{"files":["service.otlp.json"],"input":"otlp","select":"timestamp,resource.attributes.service.name,body"}`. Use `input: "otlp"` for other extensions. [Normalized fields](../docs/cli.md#otlp-json) are available to all event tools. `bloodlog_sigma_run` accepts an optional `correlation` path to a Sigma window file under the same root as the base rules. Database writes and Parquet export remain CLI-only.

## Boundaries

- The required root cannot be the filesystem root. Only relative regular files are accepted, up to 32 per list. The server walks directory descriptors with no-follow checks, rejects hard links and passes open descriptors to the CLI. No shell, arbitrary arguments, directory scans or output file options are exposed.
- Use only trusted static snapshots. All accepted files are readable by the client. A writer could still change file contents, and text can contain untrusted instructions. Treat results as evidence. This server provides no OS sandbox.
- One child runs at a time. At most eight calls can be pending, including the active call. Each request occupies one line of up to 64 KiB. Combined scanner output is limited to 2 MiB before JSON-RPC escaping.
- Scans use one worker with `--max-buffer-bytes 2097152`. Projection buffers, combined group and DISTINCT keys, and profile state each have a 2 MiB budget. A small final result can still exceed the state budget. Filter the input or use the CLI for larger jobs.
- The wall timeout defaults to 120 seconds (`--timeout 1..600`). The child disables core dumps and limits CPU time to the timeout plus one second. Linux also limits virtual address space to 512 MiB. On cancellation, timeout or output overflow the server kills the process group, falls back to the child if needed and waits up to two seconds to reap it.
- `initialize` supports `2025-11-25`, `2025-06-18` and `2024-11-05`. Other requests, including `2025-03-26` and `2026-07-28`, negotiate `2025-11-25`. The server rejects batches with `-32600` and does not implement `server/discover`.

## Client examples

Replace `/opt/bloodlog` and `/srv/evidence` with absolute paths. Keep the executable and server outside the evidence directory.

### [OpenCode v2](https://opencode.ai/docs/mcp-servers/)

Merge into `opencode.jsonc`.

```json
{"mcp":{"servers":{"bloodlog":{"type":"local","command":["python3","-I","/opt/bloodlog/mcp/bloodlog_mcp.py","--root","/srv/evidence"]}}}}
```

### [Claude Code](https://code.claude.com/docs/en/mcp)

```sh
claude mcp add --transport stdio bloodlog -- python3 -I /opt/bloodlog/mcp/bloodlog_mcp.py --root /srv/evidence
```

### [Codex](https://developers.openai.com/codex/config-reference/)

Merge into `~/.codex/config.toml`.

```toml
[mcp_servers.bloodlog]
command = "python3"
args = ["-I", "/opt/bloodlog/mcp/bloodlog_mcp.py", "--root", "/srv/evidence"]
tool_timeout_sec = 135
```

### [Cursor](https://cursor.com/docs/context/mcp)

Merge into `.cursor/mcp.json`.

```json
{"mcpServers":{"bloodlog":{"command":"python3","args":["-I","/opt/bloodlog/mcp/bloodlog_mcp.py","--root","/srv/evidence"]}}}
```
