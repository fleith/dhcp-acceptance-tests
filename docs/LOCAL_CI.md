# Reproduce CI locally

Use `run_local_ci.py` to run the jobs in [ci.yml](../.github/workflows/ci.yml)
sequentially. It reads the workflow's matrix, event filters, environment and
commands, then expands the [DHCP composite action](../.github/actions/dhcp-suite/action.yml)
to run the same test scripts and JUnit reporting policy. It doesn't publish to GitHub.
Separate target-service workflows, including factory qualification, require
their own fixtures.

## Setup

Use a trusted Git checkout, Python 3.10 or newer, Git, Bash and Docker Compose
with Linux containers. Install the dependencies once in your active Python
environment. The runner uses that interpreter for unit tests and summaries.

```sh
python -m pip install -r requirements.txt -r requirements-local-ci.txt
python run_local_ci.py --list
python run_local_ci.py --job profile-validation
```

For pip's `--target` option, set `PYTHONPATH` to the absolute path of the
dependency directory. Each job runs from a fresh working directory.

On Windows use Docker Desktop in Linux mode and Git for Windows. Start from
PowerShell. The runner looks for Git Bash in its standard install locations.
Override it with `--bash "C:\Program Files\Git\bin\bash.exe"` if necessary.
The Docker CLI uses your current context. Confirm that it points to a local,
disposable Linux test environment before running integration tests.

## Choose the profiles

```sh
python run_local_ci.py
python run_local_ci.py --job pool-exhaustion --job lifecycle-safety
python run_local_ci.py --event schedule
python run_local_ci.py --event workflow_dispatch --job dhcpv4-capacity-endurance
python run_local_ci.py --event all --list
python run_local_ci.py --event all
```

The default event is `pull_request`. The other choices are `push`, `schedule`,
`workflow_dispatch` and `all`. The last choice runs the union once, including
two endurance profiles that default to one hour each. To reproduce nondefault
GitHub repository variables, set `DHCP_CAPACITY_ENDURANCE_SECONDS` and
`DHCP_CAPACITY_ENDURANCE_MIN_COMMITS` to the same positive integers locally.
Other local test settings and Compose overrides are cleared before each job.
Use `--list` to preview selections without starting Docker.

## Reports and resumption

The runner prints a run ID and writes the following under `.local-ci/<run-id>/`.

- `summary.md` lists all selected profiles, current outcomes, durations and report links.
- `status.json` records the selection, input digest, attempt IDs and step exit codes.
- Each attempt has an `execution.log`, an isolated `work/` directory and, for
  jobs with JUnit reporting, a `summary.md` produced by the same script as CI.
  Raw reports and metrics are under `work/test-results/`.

Replace the example ID below with the one printed by your run.

```sh
python run_local_ci.py --resume 20261212-104749-c52fb2f8
```

Resume reuses passed profiles and retries pending, interrupted and failed
profiles in fresh directories. It keeps previous attempts and rejects changed
source or matrix inputs. Start a new run after editing the suite. The digest
doesn't pin external images, downloaded packages or Docker settings. Keep
those consistent across attempts. The exit code is zero only when all selected
profiles pass the workflow's checks, including its expected-failure policy.

## Isolation and safety

Integration jobs use privileged test containers, fixed names and fixed network
ranges. Some deliberately kill the test server or exhaust its disposable lease
storage. Avoid concurrent test runs on the same Docker engine, even from
different checkouts. The runner locks its checkout and refuses to start a
profile if a reserved container name already exists. If interrupted, inspect
Docker for leftover fixtures before resuming. Each attempt sets a unique
Compose project name formed from `dhcplocal` and its attempt directory name.

Each profile receives a snapshot of the working tree's suite files, including
non-ignored untracked test sources. Git internals and existing results stay
outside the mount. Shell scripts use LF endings. Only run reviewed source,
including workflow commands and uncommitted changes. Keep credentials outside
the suite and treat saved logs and snapshots as private.

This runner implements the workflow constructs used by this repository.
Review new GitHub Actions, expressions and matrix strategies when changing
the workflow. Local timing and host resource limits may differ from GitHub's
Ubuntu runners.
