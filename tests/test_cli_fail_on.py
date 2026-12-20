"""CLI severity-threshold exit codes for CI and pre-commit use."""

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vibe_coding_qa import Severity
from vibe_coding_qa.cli import build_parser, exit_status


def _result(severities, gate="not_verified"):
    findings = [SimpleNamespace(severity=Severity(value)) for value in severities]
    return SimpleNamespace(findings=findings, gate=gate)


class CliFailOnTests(unittest.TestCase):
    def test_gate_is_default_and_preserves_exit_codes(self):
        self.assertEqual(exit_status(_result([], "block")), 2)
        self.assertEqual(exit_status(_result([], "fail")), 1)
        self.assertEqual(exit_status(_result([], "not_verified")), 3)
        self.assertEqual(exit_status(_result([], "pass")), 0)

    def test_severity_thresholds(self):
        self.assertEqual(exit_status(_result(["low"]), "high"), 0)
        self.assertEqual(exit_status(_result(["high"]), "high"), 1)
        self.assertEqual(exit_status(_result(["medium", "critical"]), "medium"), 1)
        self.assertEqual(exit_status(_result(["info"]), "info"), 1)

    def test_severity_threshold_ignores_unverified_gate(self):
        result = _result([], gate="not_verified")
        self.assertEqual(exit_status(result, "high"), 0)

    def test_parser_accepts_fail_on_for_scan_and_gate(self):
        parser = build_parser()
        scan = parser.parse_args(["scan", "--repo", ".", "--fail-on", "high"])
        self.assertEqual(scan.fail_on, "high")
        gate = parser.parse_args(["gate", "--repo", "."])
        self.assertEqual(gate.fail_on, "gate")


if __name__ == "__main__":
    unittest.main()
