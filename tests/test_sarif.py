"""SARIF 2.1.0 export for CI and GitHub Code Scanning."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vibe_coding_qa import Finding, ModuleResult, ScanResult, Severity, Status
from vibe_coding_qa.reporters import sarif_report, write_reports


class SarifReportTests(unittest.TestCase):
    def _result(self) -> ScanResult:
        repo = Path(tempfile.mkdtemp(prefix="vcqa-sarif-"))
        finding_critical = Finding(
            rule="security:client-side-secret",
            module="security",
            severity=Severity.CRITICAL,
            file=repo / "src" / "client.ts",
            line=3,
            column=5,
            message="Critical credential exposed in client code.",
            suggestion="Move the credential server-side.",
            confidence="high",
        )
        finding_low = Finding(
            rule="quality:console-log-in-production",
            module="quality",
            severity=Severity.LOW,
            file=Path("src/app.tsx"),
            line=9,
            message="console.log left in production code.",
            fixable=True,
        )
        finding_medium = Finding(
            rule="security:client-side-secret",
            module="security",
            severity=Severity.MEDIUM,
            file=repo / "src" / "other.ts",
            line=1,
            message="Another occurrence.",
        )
        module = ModuleResult(
            module="security",
            status=Status.BLOCK,
            score=20.0,
            findings=[finding_critical, finding_low, finding_medium],
        )
        result = ScanResult(repo=repo, modules=[module])
        result._assessment = {"overall_score": 20.0, "gate": "block"}
        return result

    def test_sarif_document_shape_and_mapping(self):
        result = self._result()
        doc = json.loads(sarif_report(result))
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Vibe Coding QA")
        self.assertTrue(run["tool"]["driver"]["informationUri"].startswith("https://"))

        results = run["results"]
        self.assertEqual(len(results), 3)
        levels = {item["ruleId"] + ":" + item["level"] for item in results}
        self.assertIn("security:client-side-secret:error", levels)
        self.assertIn("quality:console-log-in-production:note", levels)

        custom = next(item for item in results if item["ruleId"].startswith("quality"))
        location = custom["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "src/app.tsx")
        self.assertEqual(location["artifactLocation"]["uriBaseId"], "%SRCROOT%")
        self.assertEqual(location["region"]["startLine"], 9)
        self.assertNotIn("startColumn", location["region"])
        self.assertTrue(custom["properties"]["fixable"])

        rules = run["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 2)
        rule_index = {rule["id"]: i for i, rule in enumerate(rules)}
        for item in results:
            self.assertEqual(item["ruleIndex"], rule_index[item["ruleId"]])
            self.assertIn("vcqa/v1", item["partialFingerprints"])
        self.assertIn("security-severity", rules[0]["properties"])

    def test_write_reports_includes_sarif(self):
        result = self._result()
        out = Path(tempfile.mkdtemp(prefix="vcqa-sarif-out-"))
        paths = write_reports(result, out)
        self.assertIn("sarif", paths)
        self.assertTrue(paths["sarif"].is_file())
        payload = json.loads(paths["sarif"].read_text(encoding="utf-8"))
        self.assertEqual(payload["version"], "2.1.0")
        self.assertEqual(payload["runs"][0]["properties"]["gate"], "block")


if __name__ == "__main__":
    unittest.main()
