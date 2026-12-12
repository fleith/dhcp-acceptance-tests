import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml

import run_local_ci as ci


class LocalCITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = yaml.safe_load((ci.ROOT / ci.WORKFLOW).read_bytes())

    def test_event_union_and_dimensions(self):
        profiles = ci.plan(self.workflow, "all", [])
        names = {entry["name"] for entry in profiles}
        self.assertEqual(len(names), len(profiles))
        union = set()
        for event in ci.EVENTS[:-1]:
            entries = ci.plan(self.workflow, event, [])
            union.update(entry["name"] for entry in entries)
            jobs = {entry["job"] for entry in entries}
            self.assertEqual("runtime-storage-fault" in jobs, event in ("pull_request", "push"))
            self.assertEqual("dhcpv4-capacity-endurance" in jobs, event == "workflow_dispatch")
        self.assertEqual(names, union)
        cases = ci.plan(self.workflow, "push", ["focused-robustness"])
        self.assertEqual(len(cases), 4)
        self.assertEqual({item["env"]["TEST_DHCPV4_CONCURRENT_CLIENTS"] for item in cases}, {"24"})

    def test_unknown_filters_and_unsupported_expressions_are_errors(self):
        with self.assertRaises(ValueError):
            ci.plan(self.workflow, "pull_request", ["dhcpv4-capacity-endurance"])
        with self.assertRaises(ValueError):
            ci.expand("${{ secrets.SOMETHING }}", {})
        with self.assertRaises(ValueError):
            ci.applies("always()", "all")

    def test_repository_variables_use_defaults_or_explicit_values(self):
        with patch.dict(os.environ, {"DHCP_CAPACITY_ENDURANCE_SECONDS": "42"}):
            entry = ci.plan(self.workflow, "all", ["dhcpv4-capacity-endurance"])[0]
        self.assertEqual(entry["env"]["TEST_DHCPV4_CAPACITY_DURATION_SECONDS"], "42")

    def test_compatibility_requires_the_workflow_summary(self):
        cases = ci.plan(self.workflow, "all", ["compatibility"])
        allowed = [e for e in cases if e["steps"][0]["allowed"]]
        self.assertEqual(len(allowed), 2)
        self.assertEqual({e["matrix"]["server_version"] for e in allowed}, {"kea-lts", "kea-stable"})
        entry = allowed[0]
        for summary, expected in [(0, "passed"), (1, "failed")]:
            with tempfile.TemporaryDirectory() as root, patch.object(
                ci, "invoke", side_effect=[1, summary]
            ) as invoke:
                result = ci.execute(entry, Path(root), "bash", {}, {"steps": []})
                self.assertEqual(result, expected)
                argv = invoke.call_args.args[0]
                self.assertIn("--compatibility-profile", argv)
                self.assertEqual(argv[argv.index("--compatibility-profile") + 1],
                                 f"kea-{entry['matrix']['server_version']}-v4-full")
                self.assertEqual(argv[argv.index("--run-outcome") + 1], "failure")

    def test_composite_expands_all_commands_and_enforces_strict_default(self):
        entry = ci.plan(self.workflow, "push", ["dhcpv6-server-policy"])[0]
        command, summary = entry["steps"]
        self.assertIn("run_dhcpv6_preference_tests.sh --server isc-dhcpd", command["command"])
        self.assertIn("run_dhcpv6_rebind_policy_tests.sh --server isc-dhcpd", command["command"])
        self.assertFalse(command["allowed"])
        self.assertTrue(summary["always"])
        self.assertIn('--compatibility-profile ""', summary["command"])

    def test_snapshot_includes_shared_build_and_action_inputs(self):
        files = [".dockerignore", "lib/common.sh", "test-runner.Dockerfile",
                 ".github/actions/dhcp-suite/action.yml"]
        with patch.object(subprocess, "check_output", return_value="\0".join(files).encode()):
            self.assertEqual(set(ci.sources()), set(files))

    def test_missing_reports_fail_in_a_new_attempt(self):
        entry = ci.plan(self.workflow, "push", ["pool-exhaustion"])[0]
        snapshot = {"summarize_junit.py": (ci.ROOT / "summarize_junit.py").read_bytes()}
        execute_command = ci.invoke

        def simulate_server(argv, *args):
            if argv[0] == "bash":
                return 0
            return execute_command(argv, *args)

        with tempfile.TemporaryDirectory() as root, patch.object(ci, "invoke", simulate_server):
            folder = Path(root)
            old = folder / "test-results"
            old.mkdir()
            (old / "stale.xml").write_text('<testsuite><testcase name="old"/></testsuite>')
            result = ci.execute(entry, folder, "bash", snapshot, {"steps": []})
            self.assertEqual(result, "failed")
            self.assertIn("No JUnit", (folder / "summary.md").read_text())

    @patch.object(ci, "check_containers")
    @patch("builtins.print")
    def test_resume_retries_incomplete_entries_and_rejects_changed_inputs(self, _output, check):
        entries = ci.plan(self.workflow, "push", ["test"])
        state = {
            "digest": ci.fingerprint({}, entries),
            "records": [{"name": row["name"], "status": status}
                        for row, status in zip(entries, ["passed", "failed", "running", "pending"])],
        }
        with tempfile.TemporaryDirectory() as root, patch.object(
            ci, "execute", return_value="passed"
        ) as execute:
            with self.assertRaisesRegex(ValueError, "changed"):
                ci.run(Path(root), state, entries, {"file": b"modified"}, "bash")
            self.assertEqual(ci.run(Path(root), state, entries, {}, "bash"), 0)
            self.assertEqual(execute.call_count, 3)
            self.assertEqual(check.call_count, 3)
            self.assertIn("4 passed", (Path(root) / "summary.md").read_text())
            self.assertEqual(ci.run(Path(root), state, entries, {}, "bash"), 0)
            self.assertEqual(execute.call_count, 3)

    def test_interruption_runs_cleanup_and_propagates(self):
        entry = ci.plan(self.workflow, "push", ["pool-exhaustion"])[0]
        with tempfile.TemporaryDirectory() as root, patch.object(
            ci, "invoke", side_effect=[KeyboardInterrupt(), 0, 1]
        ) as invoke:
            with self.assertRaises(KeyboardInterrupt):
                ci.execute(entry, Path(root), "bash", {}, {"steps": []})
            self.assertEqual(invoke.call_args_list[1].args[0][:3], ["docker", "compose", "down"])

    def test_existing_containers_block_execution(self):
        with patch.object(subprocess, "check_output", return_value="other\ndhcp-test-server\n"):
            with self.assertRaisesRegex(ValueError, "dhcp-test-server"):
                ci.check_containers()


if __name__ == "__main__":
    unittest.main()
