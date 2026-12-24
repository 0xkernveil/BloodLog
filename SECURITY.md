# Reporting a vulnerability

Please report suspected vulnerabilities privately through [GitHub Security Advisories for 0xkernveil/BloodLog](https://github.com/0xkernveil/BloodLog/security/advisories/new). If the form is unavailable, open a public issue asking **only** for a private security contact. Wait for a private channel before sharing details. See [GitHub's reporting guide](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately).

Include the affected version or commit, operating system, architecture, input format, flags, impact and minimal steps using synthetic data. Remove credentials, private paths, customer/employer logs and identifying information. Never attach real EVTX captures, private rule packs or production logs. Please coordinate disclosure with the maintainer.

## Security boundaries

BloodLog v0.3.0 is experimental. It checks input framing, EVTX header/chunk CRCs, HTML escaping, output path collisions and explicit memory limits. Report crashes, memory safety bugs, HTML injection/XSS in `-f html` output, unintended file overwrites or unbounded memory exhaustion on malformed inputs.

- **Trusted VRL programs & rules:** In-process VRL runs with `stdlib-base` + `enable_crypto_functions` and disables environment, filesystem, system, network and `log` functions, with a per-stage execution checkpoint cap — however, it is **not** a sandbox for untrusted programs. Only run trusted VRL scripts and Sigma rules.
- **Plaintext logs & reports:** CLI output, HTML reports and BloodDB exports may contain sensitive fields from your logs. Use `--select` to project only required fields before sharing output. Do not pass secrets in CLI arguments (`--vrl-expr`, `--define`), as command-line arguments can appear in process listings and shell history.
- **Optional PyArrow adapter:** Full Parquet row reading invokes `.venv/bin/python -I scripts/formats.py` without a shell under the current user's privileges.
- **Atomic output publishing:** `-o PATH` writes to a temporary file, syncs and links it into place without overwriting existing files. Physical power-loss durability is not claimed.

See [docs/architecture.md](docs/architecture.md) for memory bounds and [docs/vrl.md](docs/vrl.md) for VRL runtime boundaries.
