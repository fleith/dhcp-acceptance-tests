"""Verify focused JUnit evidence against selected Gherkin scenarios."""
from collections import Counter
from pathlib import Path
import xml.etree.ElementTree as ET


def expected_cases(args, env):
    from behave.parser import parse_file
    from behave.tag_expression import TagExpression

    expressions = [arg.split("=", 1)[1] for arg in args if arg.startswith("--tags=")]
    selection = TagExpression(expressions)
    backend = env.get("TEST_SERVER_IMPL", "isc-dhcpd")
    expected = Counter()
    for path in Path("features").glob("*.feature"):
        for scenario in parse_file(str(path)).walk_scenarios():
            tags = set(scenario.effective_tags)
            if not selection.check(tags):
                continue
            if "isc" in tags and backend not in ("isc", "isc-dhcpd"):
                continue
            if "kea" in tags and backend != "kea":
                continue
            if backend == "kea" and tags.intersection({
                "reference_malformed_option_tail_divergence",
                "reference_malformed_dhcpv6_information_divergence",
            }):
                continue
            if "requires_factory_lifecycle" in tags and not env.get("TEST_FACTORY_LIFECYCLE_COMMAND"):
                continue
            expected[path.stem, scenario.name] += 1
    if "@option82_factory_namespaces" in expressions:
        count = 6 if env.get("TEST_FACTORY_LIFECYCLE_COMMAND") else 2
        if sum(expected.values()) != count:
            raise ValueError(f"Factory profile requires {count} scenarios")
    return expected


def check_reports(directory, expected):
    passed = Counter()
    for report in Path(directory).glob("*.xml"):
        for case in ET.parse(report).iter("testcase"):
            if case.get("status") == "passed" and not any(
                case.find(tag) is not None for tag in ("skipped", "failure", "error")
            ):
                passed[case.get("classname", "").split(".")[0], case.get("name")] += 1
    if not expected or passed != expected:
        raise ValueError(
            f"Focused execution mismatch: expected {sum(expected.values())}, "
            f"passed {sum(passed.values())}, missing {list(expected - passed)}, "
            f"unexpected {list(passed - expected)}"
        )
