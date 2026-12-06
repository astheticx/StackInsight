import json
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired
from unittest.mock import patch

from app.schemas.scan import Finding
from app.services.normalization_service import summarize_findings
from app.services.osv_service import (
    _normalize_severity,
    normalize_osv_results,
    scan_osv_repository,
)


class OsvNormalizationTests(unittest.TestCase):
    def test_database_severity_takes_precedence_over_cvss_vector(self):
        self.assertEqual(
            _normalize_severity(
                {
                    "database_specific": {"severity": "HIGH"},
                    "severity": [
                        {
                            "type": "CVSS_V3",
                            "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        }
                    ],
                }
            ),
            "HIGH",
        )

    def test_moderate_database_severity_maps_to_medium(self):
        self.assertEqual(
            _normalize_severity({"database_specific": {"severity": "MODERATE"}}),
            "MEDIUM",
        )

    def test_cvss_v3_vector_maps_by_base_score(self):
        self.assertEqual(
            _normalize_severity(
                {
                    "severity": [
                        {
                            "type": "CVSS_V3",
                            "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        }
                    ]
                }
            ),
            "CRITICAL",
        )

    def test_cvss_v4_vector_maps_by_base_score(self):
        self.assertEqual(
            _normalize_severity(
                {
                    "severity": [
                        {
                            "type": "CVSS_V4",
                            "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N",
                        }
                    ]
                }
            ),
            "CRITICAL",
        )

    def test_invalid_and_missing_severity_remain_info(self):
        self.assertEqual(_normalize_severity({}), "INFO")
        self.assertEqual(
            _normalize_severity(
                {
                    "database_specific": {"severity": "UNRATED"},
                    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/invalid"}],
                }
            ),
            "INFO",
        )

    def test_normalizes_advisories_and_deduplicates_aliases(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            repo_dir = Path(temp_dir)
            vulnerability = {
                "id": "GHSA-abcd-efgh-ijkl",
                "aliases": ["CVE-2024-12345"],
                "summary": "Example vulnerable package",
                "details": "An issue can expose sensitive information.",
                "database_specific": {
                    "severity": "HIGH",
                    "cwe_ids": ["CWE-200"],
                },
                "affected": [
                    {
                        "package": {"name": "example", "ecosystem": "PyPI"},
                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0"}]}],
                    }
                ],
            }
            output = {
                "results": [
                    {
                        "source": {"path": str(repo_dir / "requirements.txt")},
                        "packages": [
                            {
                                "package": {
                                    "name": "example",
                                    "version": "1.0",
                                    "ecosystem": "PyPI",
                                },
                                "groups": [{"ids": ["GHSA-abcd-efgh-ijkl", "CVE-2024-12345"]}],
                                "vulnerabilities": [
                                    vulnerability,
                                    {
                                        **vulnerability,
                                        "id": "CVE-2024-12345",
                                        "aliases": ["GHSA-abcd-efgh-ijkl"],
                                    },
                                ],
                            }
                        ],
                    }
                ]
            }

            findings = normalize_osv_results(output, repo_dir)

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.scanner, "osv-scanner")
        self.assertEqual(finding.rule_id, "CVE-2024-12345")
        self.assertEqual(finding.title, "Example vulnerable package")
        self.assertEqual(finding.severity, "HIGH")
        self.assertEqual(finding.file_path, "requirements.txt")
        self.assertEqual(finding.cwe, ["CWE-200"])
        self.assertEqual(finding.owasp, [])
        self.assertIsNone(finding.start_line)
        self.assertIsNone(finding.end_line)
        self.assertEqual(finding.package_name, "example")
        self.assertEqual(finding.package_version, "1.0")
        self.assertEqual(finding.ecosystem, "PyPI")
        self.assertEqual(finding.fixed_version, "2.0")

    def test_falls_back_to_advisory_id_and_info_severity(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            finding = normalize_osv_results(
                {
                    "results": [
                        {
                            "source": {"path": str(Path(temp_dir) / "package-lock.json")},
                            "packages": [
                                {
                                    "package": {"name": "pkg", "version": "1", "ecosystem": "npm"},
                                    "vulnerabilities": [{"id": "GHSA-example", "aliases": []}],
                                }
                            ],
                        }
                    ]
                },
                Path(temp_dir),
            )[0]

        self.assertEqual(finding.rule_id, "GHSA-example")
        self.assertEqual(finding.title, "GHSA-example")
        self.assertEqual(finding.severity, "INFO")

    def test_summarizes_findings_from_multiple_scanners(self):
        findings = [
            Finding(
                scanner="semgrep",
                rule_id="rule",
                title="Code issue",
                description="description",
                severity="HIGH",
                file_path="app.py",
                start_line=3,
                end_line=3,
            ),
            Finding(
                scanner="osv-scanner",
                rule_id="CVE-2024-12345",
                title="Dependency issue",
                description="description",
                severity="MEDIUM",
                file_path="requirements.txt",
            ),
        ]

        summary = summarize_findings(findings)

        self.assertEqual(summary.high, 1)
        self.assertEqual(summary.medium, 1)
        self.assertEqual(summary.critical, 0)


class OsvExecutionTests(unittest.TestCase):
    def test_exit_code_one_is_valid_vulnerability_result(self):
        with tempfile.TemporaryDirectory() as temp_dir, patch(
            "app.services.osv_service._find_osv_binary", return_value="osv-scanner"
        ), patch(
            "app.services.osv_service.subprocess.run",
            return_value=CompletedProcess(
                args=["osv-scanner"],
                returncode=1,
                stdout=json.dumps({"results": []}),
                stderr="",
            ),
        ) as run:
            findings = scan_osv_repository(Path(temp_dir))

        self.assertEqual(findings, [])
        self.assertIn("scan", run.call_args.args[0])
        self.assertIn("--format", run.call_args.args[0])

    def test_missing_binary_and_execution_failures_are_graceful(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            repo_dir = Path(temp_dir)
            with patch("app.services.osv_service._find_osv_binary", return_value=None):
                self.assertEqual(scan_osv_repository(repo_dir), [])

            with patch(
                "app.services.osv_service._find_osv_binary", return_value="osv-scanner"
            ), patch(
                "app.services.osv_service.subprocess.run",
                side_effect=TimeoutExpired("osv-scanner", 180),
            ):
                self.assertEqual(scan_osv_repository(repo_dir), [])

            with patch(
                "app.services.osv_service._find_osv_binary", return_value="osv-scanner"
            ), patch(
                "app.services.osv_service.subprocess.run",
                return_value=CompletedProcess(
                    args=["osv-scanner"], returncode=0, stdout="{invalid", stderr=""
                ),
            ):
                self.assertEqual(scan_osv_repository(repo_dir), [])

            with patch(
                "app.services.osv_service._find_osv_binary", return_value="osv-scanner"
            ), patch(
                "app.services.osv_service.subprocess.run",
                return_value=CompletedProcess(
                    args=["osv-scanner"], returncode=2, stdout="", stderr="failed"
                ),
            ):
                self.assertEqual(scan_osv_repository(repo_dir), [])
