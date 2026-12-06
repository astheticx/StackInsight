import json
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from app.services.checkov_service import normalize_checkov_results, scan_checkov_repository


class CheckovNormalizationTests(unittest.TestCase):
    def test_normalizes_framework_report_array_and_failed_checks_only(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            repo_dir = Path(temp_dir)
            output = [
                {
                    "check_type": "dockerfile",
                    "results": {
                        "failed_checks": [
                            {
                                "check_id": "CKV_DOCKER_2",
                                "check_name": "Ensure HEALTHCHECK exists",
                                "check_result": "FAILED",
                                "severity": None,
                                "file_path": str(repo_dir / "Dockerfile"),
                                "file_line_range": [5, 6],
                                "code_block": [[5, "FROM alpine"]],
                                "resource": "Dockerfile",
                                "guideline": "https://example.test/healthcheck",
                            }
                        ],
                        "passed_checks": [
                            {
                                "check_id": "CKV_DOCKER_1",
                                "check_name": "Passed check",
                                "file_path": str(repo_dir / "Dockerfile"),
                            }
                        ],
                    },
                },
                {
                    "check_type": "github_actions",
                    "results": {
                        "failed_checks": [
                            {
                                "check_id": "CKV_GHA_1",
                                "check_name": "Pin action versions",
                                "check_result": "FAILED",
                                "severity": "HIGH",
                                "file_path": ".github/workflows/ci.yml",
                                "file_line_range": [10, 12],
                            }
                        ]
                    },
                },
            ]

            findings = normalize_checkov_results(output, repo_dir)

        self.assertEqual(len(findings), 2)
        docker_finding, action_finding = findings
        self.assertEqual(docker_finding.scanner, "checkov")
        self.assertEqual(docker_finding.rule_id, "CKV_DOCKER_2")
        self.assertEqual(docker_finding.title, "Ensure HEALTHCHECK exists")
        self.assertEqual(docker_finding.severity, "INFO")
        self.assertEqual(docker_finding.file_path, "Dockerfile")
        self.assertEqual(docker_finding.start_line, 5)
        self.assertEqual(docker_finding.end_line, 6)
        self.assertEqual(docker_finding.resource, "Dockerfile")
        self.assertEqual(docker_finding.guideline, "https://example.test/healthcheck")
        self.assertEqual(action_finding.file_path, ".github/workflows/ci.yml")
        self.assertEqual(action_finding.start_line, 10)
        self.assertEqual(action_finding.end_line, 12)
        self.assertEqual(action_finding.severity, "HIGH")

    def test_normalizes_a_single_report_object(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            finding = normalize_checkov_results(
                {
                    "check_type": "dockerfile",
                    "results": {
                        "failed_checks": [
                            {
                                "check_id": "CKV_DOCKER_3",
                                "check_name": "Ensure a non-root user is configured",
                                "severity": "MEDIUM",
                                "file_path": "Dockerfile",
                                "file_line_range": [3],
                            }
                        ]
                    },
                },
                Path(temp_dir),
            )[0]

        self.assertEqual(finding.rule_id, "CKV_DOCKER_3")
        self.assertEqual(finding.severity, "MEDIUM")
        self.assertEqual(finding.file_path, "Dockerfile")
        self.assertEqual(finding.start_line, 3)
        self.assertEqual(finding.end_line, 3)

    def test_missing_and_null_severity_normalize_to_info(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            repo_dir = Path(temp_dir)
            base_check = {
                "check_id": "CKV_DOCKER_2",
                "check_name": "Ensure HEALTHCHECK exists",
                "file_path": "Dockerfile",
            }
            findings = normalize_checkov_results(
                {
                    "results": {
                        "failed_checks": [
                            base_check,
                            {**base_check, "severity": None},
                        ]
                    }
                },
                repo_dir,
            )

        self.assertEqual([finding.severity for finding in findings], ["INFO", "INFO"])


class CheckovExecutionTests(unittest.TestCase):
    def test_missing_executable_and_command_failures_return_no_findings(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            repo_dir = Path(temp_dir)
            with patch("app.services.checkov_service._find_checkov_binary", return_value=None):
                self.assertEqual(scan_checkov_repository(repo_dir), [])

            with patch(
                "app.services.checkov_service._find_checkov_binary",
                return_value="checkov",
            ), patch(
                "app.services.checkov_service.subprocess.run",
                return_value=CompletedProcess(
                    args=["checkov"], returncode=2, stdout="", stderr="failed"
                ),
            ):
                self.assertEqual(scan_checkov_repository(repo_dir), [])

            with patch(
                "app.services.checkov_service._find_checkov_binary",
                return_value="checkov",
            ), patch(
                "app.services.checkov_service.subprocess.run",
                return_value=CompletedProcess(
                    args=["checkov"], returncode=1, stdout="not json", stderr=""
                ),
            ):
                self.assertEqual(scan_checkov_repository(repo_dir), [])

    def test_exit_code_one_with_valid_json_is_a_scan_result(self):
        with tempfile.TemporaryDirectory() as temp_dir, patch(
            "app.services.checkov_service._find_checkov_binary", return_value="checkov"
        ), patch(
            "app.services.checkov_service.subprocess.run",
            return_value=CompletedProcess(
                args=["checkov"],
                returncode=1,
                stdout=json.dumps({"results": {"failed_checks": []}}),
                stderr="",
            ),
        ) as run:
            findings = scan_checkov_repository(Path(temp_dir))

        self.assertEqual(findings, [])
        self.assertIn("--framework", run.call_args.args[0])
        self.assertIn("dockerfile", run.call_args.args[0])
        self.assertIn("github_actions", run.call_args.args[0])
        self.assertIn("-o", run.call_args.args[0])
        self.assertIn("json", run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
