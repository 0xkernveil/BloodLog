"""Pipe native detection operations into guarded BloodDB transactions."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LINE_LIMIT = (16 << 20) + 65536
BATCH_LIMIT = 24 << 20
PUT = re.compile(rb'\{"op":"put","id":"(bl1_[0-9a-f]{64})","doc":\{"id":"\1",')


def save(path, state, previous):
    """Publish only after a successful transaction and complete acknowledgments."""
    if path is None:
        return None
    data = json.dumps(state, sort_keys=True).encode() + b"\n"
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        name = Path(tmp.name)
        try:
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
            if previous is None:
                os.link(name, path)
            else:
                if read_checkpoint(path) != previous:
                    raise ValueError("checkpoint changed during export")
                os.replace(name, path)
        finally:
            name.unlink(missing_ok=True)
    return data


def read_checkpoint(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected a regular checkpoint file")
    with path.open("rb") as src:
        data = src.read(4097)
    if len(data) > 4096:
        raise ValueError("oversized checkpoint")
    return data


def export(args, command):
    binary = os.environ.get("BLOODDB_BIN", str(ROOT.parent / "blooddb/build/blooddb"))
    database = args.database.resolve(strict=True)
    stat = database.stat()
    target = [str(database), "--branch", args.branch]

    def head():
        raw = subprocess.check_output([binary, "log", *target, "--limit", "1"], stdin=subprocess.DEVNULL)
        return json.loads(raw)["commit"] if raw.strip() else 0

    # Store only hashes of local paths, options and the exact operation stream.
    identity = [str(database), stat.st_dev, stat.st_ino, args.branch, os.getcwd(), command]
    job = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    digest = hashlib.sha256()
    checkpoint = args.checkpoint
    previous = None
    commit = head()
    skip = 0
    if checkpoint is not None:
        if checkpoint.is_symlink():
            raise ValueError("checkpoint cannot be a symlink")
        if checkpoint.exists():
            previous = read_checkpoint(checkpoint)
            saved = json.loads(previous)
            if (not isinstance(saved, dict) or saved.get("version") != 1 or saved.get("job") != job
                    or saved.get("head") != commit or type(saved.get("rows")) is not int or saved["rows"] < 0):
                raise ValueError("incompatible checkpoint or changed BloodDB head")
            skip = saved["rows"]
            if skip == 0 and digest.hexdigest() != saved["digest"]:
                raise ValueError("operation prefix differs from checkpoint")
        else:
            previous = save(checkpoint, dict(version=1, job=job, head=commit, rows=0,
                                             digest=digest.hexdigest()), None)

    pending = bytearray()
    ids = []
    count = batches = 0

    def publish():
        nonlocal commit, previous, batches
        if not ids:
            return
        reply = subprocess.check_output([binary, "batch", *target, "--atomic", "--if-head", str(commit)],
                                        input=pending)
        acks = [json.loads(line) for line in reply.splitlines()]
        if [a.get("id") for a in acks if a.get("op") == "put"] != ids or len(acks) != len(ids):
            raise ValueError("unexpected BloodDB batch acknowledgments")
        info = json.loads(subprocess.check_output([binary, "log", *target, "--limit", "1"],
                                                 stdin=subprocess.DEVNULL))
        if (info["parents"] != ([commit] if commit else []) or info["rev"] != acks[-1]["rev"]
                or info["changes"] != len(ids)):
            raise ValueError("unexpected BloodDB commit after batch")
        commit = info["commit"]
        previous = save(checkpoint, dict(version=1, job=job, head=commit, rows=count,
                                         digest=digest.hexdigest()), previous)
        pending.clear()
        ids.clear()
        batches += 1

    cmd = [ROOT / "build/bloodlog", command[0], "--format", "blooddb-batch", *command[1:]]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE) as producer:
        try:
            while line := producer.stdout.readline(LINE_LIMIT + 1):
                match = PUT.match(line)
                if not match or len(line) > LINE_LIMIT or not line.endswith(b"\n"):
                    raise ValueError("invalid or oversized native put operation")
                if count < skip:
                    digest.update(line)
                    count += 1
                    if count == skip and digest.hexdigest() != saved["digest"]:
                        raise ValueError("operation prefix differs from checkpoint")
                    continue
                if len(pending) + len(line) > BATCH_LIMIT:
                    publish()
                pending.extend(line)
                digest.update(line)
                count += 1
                ids.append(match[1].decode())
                if len(ids) == args.batch_size:
                    publish()
            if producer.wait():
                raise ValueError("native producer failed")
            if count < skip:
                raise ValueError("operation stream shorter than checkpoint")
            publish()
        finally:
            if producer.poll() is None:
                producer.kill()
    print(json.dumps(dict(documents=count, resumed=skip, batches=batches, head=commit)))


def main():
    parser = argparse.ArgumentParser(prog="bloodlog export-blooddb", allow_abbrev=False,
                                     usage="%(prog)s DB [OPTIONS] -- sigma|vrl|correlate ...")
    parser.add_argument("database", type=Path)
    parser.add_argument("--branch", default="main")
    parser.add_argument("--checkpoint", type=Path)
    parser.add_argument("--batch-size", type=int, default=512)
    argv = sys.argv[1:]
    split = argv.index("--") if "--" in argv else len(argv)
    args = parser.parse_args(argv[:split])
    command = argv[split + 1:]
    if not command or command[0] not in ("sigma", "correlate", "vrl"):
        parser.error("expected -- followed by sigma, vrl or correlate")
    if not 1 <= args.batch_size <= 4096:
        parser.error("batch size must be in 1..4096")
    for arg in command:
        if arg == "--":
            break
        if arg in ("-o", "--output"):
            parser.error("the sink owns the output")
    try:
        export(args, command)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        sys.exit(f"bloodlog export-blooddb: {exc}")


if __name__ == "__main__":
    main()
