import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from summarize_junit import main


# The relevant fields from Kea 3.0.3/3.2.0 Behave output. The ACK assertion
# shares the same error message, so the failing step is significant.
MISSING_ROUTE = """
<testcase name="Server returns configured classless routes in OFFER and ACK">
  <failure type="AssertionError" message="DHCP response is missing Classless Static Route option 121">
    Failing step: Then the transaction-specific DHCPOFFER contains the configured classless routes ... failed in 0.000s
    Location: features/dhcp_rfc3442_classless_routes.feature:9
    Assertion Failed: DHCP response is missing Classless Static Route option 121
  </failure>
</testcase>"""
REPORT = "TESTS-dhcp_rfc3442_classless_routes.xml"
LTS = "kea-kea-lts-v4-full"


class SummarizeJunitTests(unittest.TestCase):
    def summarize(self, cases, *, profile=LTS, outcome="failure", filename=REPORT,
                  directory=None, attributes="", interrupted=False):
        with tempfile.TemporaryDirectory() as temp:
            args = ["summarize_junit.py", "--results", temp, "--run-outcome", outcome]
            if profile:
                args += ["--compatibility-profile", profile]
            if cases is not None:
                folder = Path(temp) / (directory or (profile or LTS).removesuffix("-full"))
                folder.mkdir()
                if interrupted:
                    (folder / "behave-exit-status").write_text("running\n")
                (folder / filename).write_text(
                    f"<testsuite {attributes}>{cases}</testsuite>", encoding="utf-8"
                )
            output = io.StringIO()
            with (
                patch.object(sys, "argv", args),
                patch.dict("os.environ", {"GITHUB_STEP_SUMMARY": ""}),
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(output),
            ):
                code = main()
            return code, output.getvalue()

    def test_interrupted_known_failure_is_rejected(self):
        code, output = self.summarize(MISSING_ROUTE, interrupted=True)
        self.assertEqual(code, 1)
        self.assertIn("did not finish", output)

    def test_exact_known_kea_difference(self):
        for profile in (LTS, "kea-kea-stable-v4-full"):
            with self.subTest(profile=profile):
                code, output = self.summarize(MISSING_ROUTE, profile=profile)
                self.assertEqual(code, 0, output)
                self.assertIn("Expected compatibility differences", output)

    def test_different_profile_or_report_is_unexpected(self):
        for options in (
            {"profile": None},
            {"profile": "kea-baseline-v4-full"},
            {"profile": "kea-kea-lts-v6-full"},
            {"profile": "kea-kea-lts-v4-known-divergences"},
            {"profile": "isc-dhcpd-isc-final-v4-full"},
            {"directory": "kea-kea-stable-v4"},
            {"filename": "TESTS-other.xml"},
        ):
            with self.subTest(options=options):
                self.assertEqual(self.summarize(MISSING_ROUTE, **options)[0], 1)

    def test_same_feature_different_failure_or_error_is_unexpected(self):
        for case in (
            MISSING_ROUTE.replace("Server returns", "Another scenario returns"),
            MISSING_ROUTE.replace("DHCPOFFER", "DHCPACK"),
            MISSING_ROUTE.replace("is missing", "has malformed"),
            MISSING_ROUTE.replace("AssertionError", "ValueError"),
            MISSING_ROUTE.replace("failure", "error"),
        ):
            with self.subTest(case=case):
                self.assertEqual(self.summarize(case)[0], 1)
                self.assertEqual(self.summarize(MISSING_ROUTE + case)[0], 1)

    def test_missing_empty_skipped_and_inconsistent_evidence_fail(self):
        for cases in (None, "", "<testcase><skipped/></testcase>", "<testcase>"):
            with self.subTest(cases=cases):
                self.assertEqual(self.summarize(cases, outcome="success")[0], 1)
        self.assertEqual(self.summarize(MISSING_ROUTE, attributes='errors="1"')[0], 1)

    def test_runtime_failure_and_cancellation_fail(self):
        self.assertEqual(self.summarize("<testcase/>")[0], 1)
        self.assertEqual(self.summarize(MISSING_ROUTE, outcome="cancelled")[0], 1)

    def test_resolved_divergence_is_a_pass(self):
        self.assertEqual(self.summarize("<testcase/>", outcome="success")[0], 0)


if __name__ == "__main__":
    unittest.main()
