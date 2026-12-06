from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from app.schemas.scan import Finding
from app.services.semgrep_service import (
    _create_scan_temp_directory,
    _scan_temp_directory_parent,
    scan_repository,
)


class ScanTempDirectoryTests(unittest.TestCase):
    def test_windows_scan_temp_directory_uses_project_location(self):
        project_root = Path(__file__).resolve().parents[2]
        with patch("app.services.semgrep_service.sys.platform", "win32"):
            self.assertEqual(_scan_temp_directory_parent(), project_root)

            with patch(
                "app.services.semgrep_service.tempfile.mkdtemp",
                return_value=str(project_root / "stackinsight_scan_test"),
            ) as make_temp_dir:
                _create_scan_temp_directory()

        make_temp_dir.assert_called_once_with(
            prefix="stackinsight_scan_",
            dir=str(project_root),
        )

    def test_non_windows_scan_temp_directory_uses_default_temp_location(self):
        with patch("app.services.semgrep_service.sys.platform", "linux"):
            self.assertIsNone(_scan_temp_directory_parent())

            with patch(
                "app.services.semgrep_service.tempfile.mkdtemp",
                return_value="/tmp/stackinsight_scan_test",
            ) as make_temp_dir:
                _create_scan_temp_directory()

        make_temp_dir.assert_called_once_with(prefix="stackinsight_scan_")


class CombinedScanTests(unittest.TestCase):
    def test_scanners_share_clone_and_ai_receives_combined_findings(self):
        osv_finding = Finding(
            scanner="osv-scanner",
            rule_id="CVE-2024-12345",
            title="Vulnerable package",
            description="Package dependency finding",
            severity="MEDIUM",
            file_path="requirements.txt",
            package_name="tornado",
            package_version="4.5.1",
            ecosystem="PyPI",
        )
        checkov_finding = Finding(
            scanner="checkov",
            rule_id="CKV_DOCKER_2",
            title="Ensure HEALTHCHECK exists",
            description="Check failed.",
            severity="INFO",
            file_path="Dockerfile",
        )
        zap_finding = Finding(
            scanner="zap",
            rule_id="10036-2",
            title="Server version disclosure",
            description="Runtime server version evidence",
            severity="INFO",
            file_path="http://localhost:5050/",
            runtime_technology="TornadoServer",
            runtime_version="4.5.1",
            runtime_evidence="TornadoServer/4.5.1",
        )
        received_scanner_paths = []
        analysis_calls = []
        runtime_url = "http://localhost:5050"

        def clone_repo(_url, clone_path):
            clone_path.mkdir(parents=True)

        def run_osv(clone_path):
            received_scanner_paths.append(clone_path)
            return [osv_finding]

        def run_checkov(clone_path):
            received_scanner_paths.append(clone_path)
            return [checkov_finding]

        def run_zap(target_url, work_dir):
            self.assertEqual(target_url, runtime_url)
            self.assertEqual(work_dir, Path(clone.call_args.args[1]).parent)
            return [zap_finding]

        def analyze(findings):
            analysis_calls.append(findings)
            self.assertEqual(len(findings), 4)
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
                "app.services.checkov_service.scan_checkov_repository",
                side_effect=run_checkov,
            ), patch(
                "app.services.zap_service.scan_zap_target",
                side_effect=run_zap,
            ), patch(
                "app.services.ai_service.analyze_findings",
                side_effect=analyze,
            ):
                result = scan_repository("https://github.com/example/repo", runtime_url)

        self.assertEqual(len(received_scanner_paths), 2)
        self.assertTrue(all(path == clone.call_args.args[1] for path in received_scanner_paths))
        self.assertEqual(result["total_findings"], 4)
        self.assertEqual(result["severity_summary"]["high"], 1)
        self.assertEqual(result["severity_summary"]["medium"], 1)
        self.assertEqual(result["severity_summary"]["info"], 2)
        self.assertTrue(result["ai_analysis_available"])
        self.assertEqual(result["runtime_url"], runtime_url)
        self.assertEqual(len(analysis_calls), 1)
        self.assertEqual(len(result["correlation_groups"]), 1)
        correlation = result["correlation_groups"][0]
        self.assertEqual(correlation["finding_indices"], [1, 3])
        self.assertEqual(correlation["correlation_score"], 100)
        self.assertEqual(correlation["priority"], "P2")
        self.assertTrue(correlation["runtime_confirmed"])
        self.assertEqual(
            {finding["scanner"] for finding in result["findings"]},
            {"semgrep", "osv-scanner", "checkov", "zap"},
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
