import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

from focused_reports import check_reports, expected_cases


class FocusedReports(unittest.TestCase):
    def test_factory_all_six_required_even_when_capability_misconfigured(self):
        args = ["--tags=@option82_factory_namespaces"]
        self.assertEqual(sum(expected_cases(args, {}).values()), 2)
        expected = expected_cases(args, {"TEST_FACTORY_LIFECYCLE_COMMAND": "adapter"})
        self.assertEqual(sum(expected.values()), 6)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.xml"
            root = ET.Element("testsuite")
            for feature, name in expected:
                case = ET.SubElement(root, "testcase", classname=feature + ".title",
                                     name=name, status="passed")
            ET.ElementTree(root).write(path)
            check_reports(folder, expected)
            ET.SubElement(case, "skipped")
            ET.ElementTree(root).write(path)
            with self.assertRaisesRegex(ValueError, "missing"):
                check_reports(folder, expected)
            case.remove(case.find("skipped"))
            case.set("name", "another scenario")
            ET.ElementTree(root).write(path)
            with self.assertRaisesRegex(ValueError, "unexpected"):
                check_reports(folder, expected)

    def test_outlines_and_reference_exclusions(self):
        env = {"TEST_SERVER_IMPL": "kea"}
        cases = expected_cases(["--tags=@requires_dhcpv6_interface_id_policy"], env)
        self.assertEqual(len(cases), 5)
        args = ["--tags=@focused_robustness", "--tags=@ipv6", "--tags=~@known_divergence"]
        self.assertEqual(len(expected_cases(args, env)), 1)
        self.assertEqual(len(expected_cases(args, {})), 2)

    def test_generation_is_selected(self):
        args = ["--tags=@ipv6", "--tags=@capability", "--tags=@rfc9915_generation_lifecycle"]
        self.assertEqual(len(expected_cases(args, {})), 1)

    def test_empty_selection_is_an_error(self):
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(ValueError):
            check_reports(folder, expected_cases(["--tags=@missing"], {}))
