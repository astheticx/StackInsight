import tempfile
import unittest
from unittest.mock import patch

from app.schemas.scan import Finding
from app.services.semgrep_service import scan_repository


class CombinedScanTests(unittest.TestCase):
    def test_scanners_share_clone_and_ai_receives_combined_findings(self):
        osv_finding = Finding(
            scanner="osv-scanner",
            rule_id="CVE-2024-12345",
            title="Vulnerable package",
            description="Package dependency finding",
            severity="MEDIUM",
            file_path="requirements.txt",
        )
        received_osv_path = []

        def clone_repo(_url, clone_path):
            clone_path.mkdir(parents=True)

        def run_osv(clone_path):
            received_osv_path.append(clone_path)
            return [osv_finding]

        def analyze(findings):
            self.assertEqual(len(findings), 2)
            return findings, True

        with tempfile.TemporaryDirectory() as temp_dir:
            with patch(
                "app.services.semgrep_service._find_semgrep_binary",
                return_value="semgrep",
            ), patch(
                "app.services.semgrep_service.tempfile.mkdtemp",
                return_value=temp_dir,
            ), patch(
                "app.services.semgrep_service._clone_repo",
                side_effect=clone_repo,
            ) as clone, patch(
                "app.services.semgrep_service._run_semgrep",
                return_value={
                    "results": [
                        {
                            "check_id": "python.test.rule",
                            "path": "app.py",
                            "extra": {
                                "severity": "ERROR",
                                "metadata": {},
                                "message": "Semgrep finding",
                            },
                            "start": {"line": 4},
                            "end": {"line": 4},
                        }
                    ]
                },
            ), patch(
                "app.services.osv_service.scan_osv_repository",
                side_effect=run_osv,
            ), patch(
                "app.services.ai_service.analyze_findings",
                side_effect=analyze,
            ):
                result = scan_repository("https://github.com/example/repo")

        self.assertEqual(len(received_osv_path), 1)
        self.assertEqual(clone.call_args.args[1], received_osv_path[0])
        self.assertEqual(result["total_findings"], 2)
        self.assertEqual(result["severity_summary"]["high"], 1)
        self.assertEqual(result["severity_summary"]["medium"], 1)
        self.assertTrue(result["ai_analysis_available"])
        self.assertEqual(
            {finding["scanner"] for finding in result["findings"]},
            {"semgrep", "osv-scanner"},
        )

    def test_osv_integration_exception_keeps_semgrep_results(self):
        def clone_repo(_url, clone_path):
            clone_path.mkdir(parents=True)

        def analyze(findings):
            self.assertEqual(len(findings), 1)
            return findings, False

        with tempfile.TemporaryDirectory() as temp_dir:
            with patch(
                "app.services.semgrep_service._find_semgrep_binary",
                return_value="semgrep",
            ), patch(
                "app.services.semgrep_service.tempfile.mkdtemp",
                return_value=temp_dir,
            ), patch(
                "app.services.semgrep_service._clone_repo",
                side_effect=clone_repo,
            ), patch(
                "app.services.semgrep_service._run_semgrep",
                return_value={
                    "results": [
                        {
                            "check_id": "python.test.rule",
                            "path": "app.py",
                            "extra": {
                                "severity": "ERROR",
                                "metadata": {},
                                "message": "Semgrep finding",
                            },
                            "start": {"line": 4},
                            "end": {"line": 4},
                        }
                    ]
                },
            ), patch(
                "app.services.osv_service.scan_osv_repository",
                side_effect=RuntimeError("OSV unavailable"),
            ), patch(
                "app.services.ai_service.analyze_findings",
                side_effect=analyze,
            ):
                result = scan_repository("https://github.com/example/repo")

        self.assertEqual(result["total_findings"], 1)
        self.assertEqual(result["findings"][0]["scanner"], "semgrep")
        self.assertEqual(result["severity_summary"]["high"], 1)


if __name__ == "__main__":
    unittest.main()
