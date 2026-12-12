# Testing an external DHCP server

Use a trusted disposable fixture with Docker Compose supporting `!reset`.
The image supplies its own entrypoint, configuration and HEALTHCHECK. The
external overlay removes the reference build, startup scripts and mounts.
It retains NET_ADMIN for fixture routes. Use a final `--compose-file`
overlay to supply any additional configuration or storage.

```bash
export TEST_TARGET_IMAGE=my-dhcp-fixture:local
bash ./run_dhcp_tests.sh --server external --ip-version v4
```

For the general suite match the pools, options and timers in docker-compose.yml
and the reference entrypoints. The server uses 172.29.0.2 and the test runner
uses 172.29.0.3. The v6 profile adds fd00:29::2 and fd00:29::3. Configure
the image for the selected family. The external profile uses the baseline
version label and does not apply Kea or ISC expected differences.

## Option 82 factory fixture

Use a dedicated configuration with one pool containing only 10.40.0.100
on 10.40.0.0/24 in each independent namespace.

| Namespace and Circuit-ID | Remote-ID | giaddr |
| --- | --- | --- |
| factory-a | switch-a | 172.31.0.11 |
| factory-b | switch-b | 172.31.0.12 |
| factory-c | switch-c | 172.31.0.13 |

Route all three relay addresses and 10.40.0.100/32 via 172.29.0.3 so the
runner can observe relay and unicast replies. Each exchange listens for
the full response window (5 seconds by default). Allow at least 120 seconds
for leases and quarantine, more when increasing the window.

```bash
# Two packet-only scenarios
bash ./run_option82_factory_namespace_tests.sh
# All six scenarios, with a target-specific adapter in test-state
export TEST_FACTORY_LIFECYCLE_COMMAND='python3 /app/test-state/adapter.py'
bash ./run_option82_factory_namespace_tests.sh
```

The adapter runs in the Python test container. Implement the four actions
in the [adapter contract](CONFORMANCE.md#capability-adapters) using a
fixture-only management endpoint. Use future Unix seconds or timezone-aware
ISO 8601 timestamps for absolute expiry. The service must restart inside
the fixture and retain durable state. Keep destructive controls isolated
from production. No Docker socket is required.

For live CI, package the standalone adapter at `/opt/dhcp-test/adapter.py`
in the fixture image. Manually dispatch **Factory isolation** with a trusted
image reference ending in `@sha256:<64 lowercase hex digits>` accessible
to the runner. This executes code from the image. The job requires all six
scenarios and uploads JUnit reports. Standard PR jobs run the harness unit
tests independently. A green reference matrix makes no claim about live
factory support.
