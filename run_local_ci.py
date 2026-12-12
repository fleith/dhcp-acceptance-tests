#!/usr/bin/env python3
"""Run this repository's ci.yml sequentially, with isolated, resumable attempts."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent
WORKFLOW = ".github/workflows/ci.yml"
SUITE_ACTION = "./.github/actions/dhcp-suite"
OUTPUT = ROOT / ".local-ci"
EVENTS = ("pull_request", "push", "schedule", "workflow_dispatch", "all")
CONTAINERS = {
    "dhcp-test-server", "dhcp-test-server-secondary", "dhcp-test-runner",
    "dhcp-storage-fault-runner",
}


def expand(value, row):
    """Support only ci.yml's matrix lookups and numeric repository variables."""
    def variable(match):
        key, default = match.groups()
        number = os.environ.get(key) or default
        if not number.isdecimal() or int(number) < 1:
            raise ValueError(f"{key} must be a positive integer")
        return number

    value = re.sub(r"\$\{\{ matrix\.(\w+) \}\}", lambda m: str(row[m[1]]), str(value))
    value = re.sub(r"\$\{\{ vars\.(\w+) \|\| '(\d+)' \}\}", variable, value)
    if "${{" in re.sub(r"\$\{\{ steps\.[\w-]+\.outcome \}\}", "", value):
        raise ValueError(f"Unsupported workflow expression in {value}")
    return value


def matrix_rows(matrix):
    if "include" in matrix:
        if len(matrix) != 1:
            raise ValueError("Mixed matrix dimensions and include are unsupported")
        return matrix["include"]
    if "exclude" in matrix:
        raise ValueError("Matrix exclude is unsupported")
    return [dict(zip(matrix, values)) for values in itertools.product(*matrix.values())]


def applies(condition, event):
    if not condition:
        return True
    triggers = set()
    for clause in condition.split(" || "):
        match = re.fullmatch(r"github\.event_name == '(\w+)'", clause)
        if not match or match[1] not in EVENTS[:-1]:
            raise ValueError(f"Unsupported event condition: {clause}")
        triggers.add(match[1])
    return event == "all" or event in triggers


def workflow_steps(job, action, row):
    """Inline the repository's DHCP composite action with the row's inputs."""
    for step in job["steps"]:
        if step.get("uses") != SUITE_ACTION:
            yield step
            continue
        if set(step) - {"name", "uses", "with"} or action["runs"]["using"] != "composite":
            raise ValueError("Unsupported DHCP composite action")
        inputs = {k: spec.get("default", "") for k, spec in action["inputs"].items()}
        inputs.update(step["with"])
        for inner in action["runs"]["steps"]:
            expanded = dict(inner)
            if "run" in inner:
                if expanded.pop("shell", None) != "bash":
                    raise ValueError("The DHCP action must run in Bash")
                expanded["run"] = re.sub(
                    r"\$\{\{ inputs\.([\w-]+) \}\}", lambda m: inputs[m[1]], inner["run"]
                )
            if inner.get("continue-on-error") == "${{ inputs.compatibility-profile != '' }}":
                expanded["continue-on-error"] = bool(expand(inputs["compatibility-profile"], row))
            yield expanded


def steps_for(job, action, row):
    steps = []
    for step in workflow_steps(job, action, row):
        if step.get("uses", "").split("@")[0] in {"actions/checkout", "actions/upload-artifact"}:
            continue
        if set(step) - {"name", "id", "if", "continue-on-error", "run"}:
            raise ValueError(f"Unsupported workflow step: {step}")
        if step.get("if") not in (None, "always()"):
            raise ValueError(f"Unsupported step condition: {step['if']}")
        allowed = step.get("continue-on-error", False)
        if not isinstance(allowed, bool):
            raise ValueError(f"Unsupported continue-on-error: {allowed}")
        steps.append({
            "id": step.get("id"), "name": step["name"], "always": "if" in step,
            "allowed": allowed, "command": expand(step["run"], row),
        })
    if any(s["allowed"] for s in steps) and not any(
        s["command"].startswith("python3 summarize_junit.py ") and s["always"] for s in steps
    ):
        raise ValueError("A tolerated step must have an unconditional summary")
    return steps


def plan(workflow, event, jobs):
    import yaml
    action = yaml.safe_load((ROOT / SUITE_ACTION / "action.yml").read_bytes())
    entries = []
    for name, job in workflow["jobs"].items():
        if jobs and name not in jobs:
            continue
        if not applies(job.get("if"), event):
            continue
        if set(job) - {"name", "if", "steps", "strategy", "runs-on", "timeout-minutes", "env"}:
            raise ValueError(f"Unsupported workflow keys for {name}")
        for row in matrix_rows(job.get("strategy", {}).get("matrix", {})):
            entries.append({
                "job": name, "matrix": row, "name": expand(job["name"], row),
                "timeout": job.get("timeout-minutes", 360) * 60,
                "env": {k: expand(v, row) for k, v in job.get("env", {}).items()},
                "steps": steps_for(job, action, row),
            })
    missing = set(jobs) - {entry["job"] for entry in entries}
    if missing or not entries:
        raise ValueError(f"No matching job for {event}: {sorted(missing)}")
    return entries


def sources():
    """Snapshot current CI inputs once. Never mount the checkout or ignored state."""
    paths = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT
    ).decode("utf-8").strip("\0").split("\0")
    snapshot = {}
    for name in sorted(paths):
        relative = Path(name)
        if len(relative.parts) == 1:
            if not (name == ".dockerignore" or relative.suffix in {".py", ".sh", ".md", ".Dockerfile"} or
                    (name.startswith("docker-compose") and relative.suffix == ".yml") or
                    (name.startswith("requirements") and relative.suffix == ".txt")):
                continue
        elif relative.parts[0] not in {
            ".github", "features", "tests", "adapters", "ddns", "dhcp", "kea", "docs", "lib"
        } or (relative.name != "Dockerfile" and relative.suffix not in {
            ".py", ".feature", ".sh", ".yml", ".md", ".json", ".csv", ".conf"
        }):
            continue
        path = ROOT / relative
        if path.is_symlink() or not path.resolve().is_relative_to(ROOT):
            raise ValueError(f"Refusing to stage linked source: {name}")
        if path.is_file():
            data = path.read_bytes()
            if path.suffix == ".sh":
                data = data.replace(b"\r\n", b"\n")
            snapshot[name] = data
    return snapshot


def fingerprint(snapshot, entries):
    digest = hashlib.sha256(json.dumps(entries, sort_keys=True).encode())
    for name, data in snapshot.items():
        digest.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
    return digest.hexdigest()


def bash_path():
    if os.name == "nt":
        for base in ("ProgramFiles", "LocalAppData"):
            directory = Path(os.environ.get(base, "")) / ("Programs" if base == "LocalAppData" else "")
            candidate = directory / "Git/bin/bash.exe"
            if candidate.is_file():
                return str(candidate)
        raise ValueError("Git Bash not found. Supply --bash pointing to Git's bash.exe")
    return "bash"


def check_containers():
    existing = subprocess.check_output(["docker", "ps", "-a", "--format", "{{.Names}}"], text=True)
    conflicts = CONTAINERS.intersection(existing.splitlines())
    if conflicts:
        raise ValueError(f"Existing test containers must be inspected first: {sorted(conflicts)}")


@contextmanager
def exclusive_run():
    # OS file locks are released automatically even after an interrupted run.
    with (OUTPUT / "runner.lock").open("a+b") as handle:
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ValueError("Another local CI run holds the checkout lock") from exc
        yield


def invoke(argv, cwd, env, log, timeout):
    with subprocess.Popen(argv, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT,
                          start_new_session=os.name != "nt") as process:
        try:
            return process.wait(timeout=timeout)
        except (KeyboardInterrupt, subprocess.TimeoutExpired):
            if process.poll() is None:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                   stdout=log, stderr=subprocess.STDOUT)
                else:
                    os.killpg(process.pid, signal.SIGKILL)
            raise


def execute(entry, folder, bash, snapshot, record):
    work = folder / "work"
    work.mkdir()
    for name, data in snapshot.items():
        target = work / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        if target.suffix == ".sh":
            target.chmod(0o755)

    env = {k: v for k, v in os.environ.items() if not k.startswith((
        "TEST_", "DHCPV", "KEA_", "ISC_DHCP_", "RFC", "COMPOSE_", "GITHUB_"
    ))}
    env.update(entry["env"], COMPOSE_PROJECT_NAME="dhcplocal" + folder.name,
               PYTHONIOENCODING="utf-8")
    outcomes = {}
    deadline = time.monotonic() + entry["timeout"]
    failed = False
    interrupted = False
    with (folder / "execution.log").open("w", encoding="utf-8") as log:
        for step in entry["steps"]:
            if (failed and not step["always"]) or (interrupted and step["id"]):
                if step["id"]:
                    outcomes[step["id"]] = "cancelled"
                continue
            command = re.sub(r"\$\{\{ steps\.([\w-]+)\.outcome \}\}",
                             lambda m: outcomes[m[1]], step["command"])
            print(f"\n{step['name']}\n{command}", file=log, flush=True)
            if command == "python3 -m pip install -r requirements.txt -r requirements-local-ci.txt":
                print("Using the local interpreter's preinstalled dependencies.", file=log)
                continue
            summary = command.startswith("python3 summarize_junit.py ")
            if summary or command.startswith("python3 -m unittest "):
                argv = [sys.executable, *shlex.split(command)[1:]]
            else:
                argv = [bash, "-eo", "pipefail", "-c", command]
            try:
                timeout = 120 if step["always"] and not step["id"] else max(
                    0, deadline - time.monotonic()
                )
                if summary:
                    with (folder / "summary.md").open("w", encoding="utf-8") as report:
                        code = invoke(argv, work, env, report, timeout)
                else:
                    code = invoke(argv, work, env, log, timeout)
            except (KeyboardInterrupt, subprocess.TimeoutExpired) as exc:
                interrupted |= isinstance(exc, KeyboardInterrupt)
                print("Interrupted" if interrupted else "Job exceeded workflow timeout", file=log)
                code = 130 if interrupted else 124
                failed = True
                # Killing a script tree can bypass its EXIT trap. Only tear
                # down resources in this attempt's isolated Compose project.
                if not summary and entry["job"] != "profile-validation":
                    invoke(["docker", "compose", "down", "-v", "--remove-orphans"],
                           work, env, log, 120)
            record["steps"].append({"name": step["name"], "exit_code": code})
            if step["id"]:
                outcomes[step["id"]] = "failure" if code else "success"
            if code and not step["allowed"]:
                failed = True
    if interrupted:
        raise KeyboardInterrupt
    return "failed" if failed else "passed"


def checkpoint(directory, state):
    temporary = directory / "status.tmp"
    temporary.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    temporary.replace(directory / "status.json")
    records = state["records"]
    totals = [f"{sum(r['status'] == key for r in records)} {key}"
              for key in ("passed", "failed", "running", "pending")]
    lines = ["# Local CI", "", ", ".join(totals), "",
             "| Profile | Status | Seconds | Details |", "|---|---|---:|---|"]
    for record in records:
        details = ""
        if record.get("attempt"):
            path = record["attempt"]
            details = f"[Log]({path}/execution.log)"
            if (directory / path / "summary.md").is_file():
                details += f" [JUnit summary]({path}/summary.md)"
        lines.append(f"| {record['name']} | {record['status']} | {record.get('seconds', '')} | {details} |")
    (directory / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def run(directory, state, entries, snapshot, bash):
    if fingerprint(snapshot, entries) != state["digest"]:
        raise ValueError("Sources or workflow inputs changed. Start a new run")
    records = state["records"]
    checkpoint(directory, state)
    for index, (entry, record) in enumerate(zip(entries, records, strict=True), 1):
        if record["status"] == "passed":
            continue
        if entry["job"] != "profile-validation":
            check_containers()
        attempt = f"{index:02}-{uuid.uuid4().hex[:6]}"
        folder = directory / attempt
        folder.mkdir()
        record.update(status="running", attempt=attempt, steps=[])
        record.pop("seconds", None)
        checkpoint(directory, state)
        print(f"[{index}/{len(entries)}] {entry['name']}", flush=True)
        start = time.monotonic()
        record["status"] = execute(entry, folder, bash, snapshot, record)
        record["seconds"] = round(time.monotonic() - start, 1)
        checkpoint(directory, state)
        print(f"  {record['status']} ({record['seconds']}s)", flush=True)
    return int(any(record["status"] != "passed" for record in records))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", choices=EVENTS, help="Default: pull_request")
    parser.add_argument("--job", action="append", help="Select a workflow job ID (repeatable)")
    parser.add_argument("--list", action="store_true", help="Show selected profiles without running")
    parser.add_argument("--resume", metavar="RUN_ID")
    parser.add_argument("--bash", help="Bash executable (Git Bash on Windows)")
    args = parser.parse_args()
    try:
        import yaml
    except ImportError:
        parser.error("Install requirements-local-ci.txt to read ci.yml")
    if args.resume:
        if args.event or args.job or not re.fullmatch(r"\d{8}-\d{6}-[a-f0-9]{8}", args.resume):
            parser.error("--resume needs a run ID and uses the original event and job filters")
        directory = OUTPUT / args.resume
        state = json.loads((directory / "status.json").read_text(encoding="utf-8"))
    else:
        state = {"event": args.event or "pull_request", "jobs": args.job or []}
    workflow = yaml.safe_load((ROOT / WORKFLOW).read_bytes())
    entries = plan(workflow, state["event"], state["jobs"])
    if args.list:
        for entry in entries:
            print(f"{entry['job']}: {entry['name']}")
        print(f"{len(entries)} profiles")
        return 0
    snapshot = sources()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with exclusive_run():
        if not args.resume:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            directory = OUTPUT / f"{stamp}-{uuid.uuid4().hex[:8]}"
            directory.mkdir()
            state["digest"] = fingerprint(snapshot, entries)
            state["records"] = [{"name": entry["name"], "status": "pending"} for entry in entries]
        print(f"Run {directory.name} | {directory / 'summary.md'}", flush=True)
        return run(directory, state, entries, snapshot, args.bash or bash_path())


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Local CI error: {exc}")
    except KeyboardInterrupt:
        sys.exit("Interrupted. Inspect leftover test containers before resuming this run.")
