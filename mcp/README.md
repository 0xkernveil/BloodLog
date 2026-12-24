# BloodLog MCP server

From a trusted checkout on Linux or Apple Silicon macOS, run `make bootstrap && make`. Use Python 3.10+ and a narrow, trusted read-only snapshot containing logs and rules. No pip dependencies, network listener or credentials are required.

```sh
python3 -I mcp/bloodlog_mcp.py --root "$PWD/examples"
python3 -m unittest tests/test_mcp.py
```

The first command waits for newline-delimited JSON-RPC on stdin. The second runs the subprocess tests separately. The default executable is `build/bloodlog` relative to the checkout. Only the operator can override it with `--binary`.

## Tools

| Name | Example arguments |
| --- | --- |
| bloodlog_scan | `{"files":["auth.ndjson"],"where":"event=failure","select":"host,user"}` |
| bloodlog_count | `{"files":["auth.ndjson"],"group_by":"host"}` |
| bloodlog_query | `{"files":["auth.ndjson"],"sql":"SELECT host,count(*),count(DISTINCT user) FROM logs GROUP BY host"}` |
| bloodlog_timeline | `{"files":["auth.ndjson"],"bucket":"5m","group_by":"host"}` |
| bloodlog_sigma_check | `{"rules":["rules/process.yml"]}` |
| bloodlog_sigma_run | `{"rules":["rules/process.yml"],"files":["processes.ndjson"]}` |
| bloodlog_tree | `{"files":["processes.ndjson"]}` |

Successful calls return CLI JSON as text to preserve numeric spelling. Check `isError` before parsing. File suffixes select JSON, CSV, Syslog or auditd, otherwise NDJSON. Set `input` explicitly for raw lines or ambiguous names. Use one format per call. Timeline accepts `time` for a custom timestamp field. For EVTX, Parquet, VRL and file exports use the CLI.

## Boundaries

- The required root cannot be the filesystem root. Only relative regular files are accepted, up to 32 per list. The server walks directory descriptors with no-follow checks, rejects hard links and passes open descriptors to the CLI. No shell, arbitrary arguments, directory scans or output file options are exposed.
- Use only trusted static snapshots. All accepted files are readable by the client. A writer could still change file contents, and text can contain untrusted instructions. Treat results as evidence. This server provides no OS sandbox.
- One active child, up to eight pending requests including the active call, 64 KiB input lines, 2 MiB combined CLI output before JSON-RPC escaping, 120 seconds per call by default (`--timeout 1..600`). Narrow the query after overflow. Cancellation and timeout terminate the child process group.
- Legacy initialize supports 2025-11-25, 2025-06-18 and 2024-11-05. The server accepts one message per line. It rejects batches with -32600 and never negotiates 2025-03-26. It also supports server/discover and per-request metadata for 2026-07-28.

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
