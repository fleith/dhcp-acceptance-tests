from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class RunnerFixTests(unittest.TestCase):
    def test_lifecycle_runner_excludes_container_report_path_from_msys_conversion(self):
        script = (ROOT / "run_lifecycle_tests.sh").read_text()
        self.assertIn("lib/common.sh", script)
        common = (ROOT / "lib/common.sh").read_text()
        self.assertIn('MSYS2_ENV_CONV_EXCL="TEST_RESULTS_DIR', common)
        self.assertIn('MSYS2_ARG_CONV_EXCL="TEST_RESULTS_DIR', common)
        self.assertIn('TEST_RESULTS_DIR="/app/test-results/lifecycle-${SERVER}-${suffix}"', script)
        self.assertIn("-e TEST_REQUIRE_EXECUTED_SCENARIOS=1", script)

    def test_ha_runner_preserves_container_report_path_in_msys(self):
        script = (ROOT / "run_ha_tests.sh").read_text()
        self.assertIn("lib/common.sh", script)
        common = (ROOT / "lib/common.sh").read_text()
        self.assertIn('MSYS2_ENV_CONV_EXCL="TEST_RESULTS_DIR', common)
        self.assertIn('MSYS2_ARG_CONV_EXCL="TEST_RESULTS_DIR', common)
        self.assertIn("TEST_REQUIRE_EXECUTED_SCENARIOS=1", script)

    def test_generation_runner_explicitly_includes_capability_tag(self):
        script = (ROOT / "run_dhcpv6_generation_lifecycle_tests.sh").read_text()
        selected_tags = [line.strip() for line in script.splitlines() if "--tags" in line]
        self.assertIn("--tags @capability \\", selected_tags)
        self.assertIn("--tags @rfc9915_generation_lifecycle \\", selected_tags)


if __name__ == "__main__":
    unittest.main()
