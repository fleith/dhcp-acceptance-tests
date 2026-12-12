#!/usr/bin/env python3
"""Summarize Behave JUnit reports for GitHub Actions."""

import argparse
import os
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


RUN_STATUS_FILE = "behave-exit-status"

# These profiles use Kea 3.0.3 and 3.2.0 respectively in run_dhcp_tests.sh.
MISSING_ROUTE_PROFILES = {"kea-kea-lts-v4-full", "kea-kea-stable-v4-full"}
ROUTE_SCENARIO = "Server returns configured classless routes in OFFER and ACK"
ROUTE_MESSAGE = "DHCP response is missing Classless Static Route option 121"
ROUTE_STEP = (
    "Failing step: Then the transaction-specific DHCPOFFER contains "
    "the configured classless routes ... failed in "
)


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", default="test-results")
    parser.add_argument("--title", default="DHCP acceptance tests")
    parser.add_argument("--summary-file")
    parser.add_argument("--run-outcome", choices=("success", "failure", "cancelled"))
    parser.add_argument("--compatibility-profile", help="server-version-ip-suffix from the CI matrix")
    return parser.parse_args()


def suite_elements(root):
    if root.tag == "testsuite":
        return [root]
    return list(root.findall(".//testsuite"))


def failure_record(path, case, failure):
    return {
        "name": case.attrib.get("name", "unnamed scenario"),
        "source": path.name,
        "directory": path.parent.name,
        "kind": failure.tag,
        "type": failure.get("type"),
        "message": failure.get("message"),
        "detail": (failure.text or "").strip(),
    }


def read_reports(results_dir):
    totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    failures = []
    files = sorted(results_dir.rglob("*.xml")) if results_dir.exists() else []

    for path in files:
        root = ET.parse(path).getroot()
        suites = suite_elements(root)
        if not suites:
            raise ValueError(f"{path}: missing JUnit testsuite")
        for suite in suites:
            cases = suite.findall("testcase")
            counts = {
                "tests": len(cases),
                "failures": len(suite.findall("testcase/failure")),
                "errors": len(suite.findall("testcase/error")),
                "skipped": len(suite.findall("testcase/skipped")),
            }
            for key, count in counts.items():
                if int(suite.get(key, count)) != count:
                    raise ValueError(f"{path}: inconsistent JUnit {key} count")
                totals[key] += count
            for case in cases:
                for failure in list(case.findall("failure")) + list(case.findall("error")):
                    failures.append(failure_record(path, case, failure))

    return files, totals, failures


def classify_failures(failures, profile=None):
    # An ACK failure, a different assertion in the same case, and an error
    # containing the same text must all remain release-blocking.
    expected = []
    unexpected = []
    for failure in failures:
        if (
            profile in MISSING_ROUTE_PROFILES
            and failure["directory"] == profile.removesuffix("-full")
            and failure["source"] == "TESTS-dhcp_rfc3442_classless_routes.xml"
            and failure["name"] == ROUTE_SCENARIO
            and failure["kind"] == "failure"
            and failure["type"] == "AssertionError"
            and failure["message"] == ROUTE_MESSAGE
            and failure["detail"].startswith(ROUTE_STEP)
            and not expected
        ):
            expected.append(failure)
        else:
            unexpected.append(failure)
    return expected, unexpected


def markdown(
    args,
    files,
    totals,
    expected,
    unexpected,
    problems,
):
    passed = max(
        totals["tests"] - totals["failures"] - totals["errors"] - totals["skipped"],
        0,
    )
    lines = [
        f"### {args.title}",
        "",
        "| Passed | Failed | Errors | Skipped | Reports |",
        "| ---: | ---: | ---: | ---: | ---: |",
        (
            f"| {passed} | {totals['failures']} | {totals['errors']} | "
            f"{totals['skipped']} | {len(files)} |"
        ),
    ]

    if expected:
        lines.extend(["", "**Expected compatibility differences**"])
        lines.extend(f"- `{item['source']}`: {item['name']}" for item in expected)
    if unexpected:
        lines.extend(["", "**Unexpected failures**"])
        lines.extend(f"- `{item['source']}`: {item['name']}" for item in unexpected)
    if problems:
        lines.extend(["", "**Invalid test run**"])
        lines.extend(f"- {problem}" for problem in problems)
    return "\n".join(lines) + "\n"


def emit_annotation(level, title, message):
    if os.getenv("GITHUB_ACTIONS") == "true":
        print(f"::{level} title={title}::{message}")


def main():
    args = parse_args()
    results_dir = Path(args.results)
    try:
        files, totals, failures = read_reports(results_dir)
    except (ET.ParseError, ValueError, OSError) as exc:
        print(f"Cannot verify JUnit reports: {exc}", file=sys.stderr)
        return 1
    expected, unexpected = classify_failures(failures, args.compatibility_profile)
    problems = [f"behave did not finish in {path.parent}"
                for path in results_dir.rglob(RUN_STATUS_FILE)
                if path.read_text(encoding="utf-8").strip() == "running"]
    if not files:
        problems.append("No JUnit reports were produced.")
    elif totals["tests"] <= totals["skipped"]:
        problems.append("No scenarios executed.")
    if args.run_outcome == "cancelled":
        problems.append("Test run was cancelled.")
    elif args.run_outcome == "failure" and not failures:
        problems.append("Test command failed without a JUnit scenario failure.")
    report = markdown(
        args,
        files,
        totals,
        expected,
        unexpected,
        problems,
    )
    print(report, end="")

    summary_file = args.summary_file or os.getenv("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(report)

    for item in expected:
        emit_annotation("warning", "Expected compatibility difference", item["name"])
    for item in unexpected:
        emit_annotation("error", "Unexpected DHCP test failure", item["name"])
    for problem in problems:
        emit_annotation("error", "Invalid DHCP test run", problem)

    if unexpected or problems:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
