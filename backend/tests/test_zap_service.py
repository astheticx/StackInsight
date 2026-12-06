import json
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from app.schemas.scan import ScanRequest
from app.services.zap_service import (
    HOST_GATEWAY_ALIAS,
    _docker_command,
    normalize_zap_report,
    scan_zap_target,
    translate_localhost_target,
)


class ZapTargetTranslationTests(unittest.TestCase):
    def test_localhost_targets_are_rewritten_for_the_container(self):
        self.assertEqual(
            translate_localhost_target("http://localhost:5050/app?x=1"),
            f"http://{HOST_GATEWAY_ALIAS}:5050/app?x=1",
        )
        self.assertEqual(
            translate_localhost_target("http://127.0.0.1:5050"),
            f"http://{HOST_GATEWAY_ALIAS}:5050",
        )
        self.assertEqual(
            translate_localhost_target("http://[::1]:5050"),
            f"http://{HOST_GATEWAY_ALIAS}:5050",
        )

    def test_remote_urls_remain_unchanged(self):
        target = "https://example.test:8443/a?x=1"
        self.assertEqual(translate_localhost_target(target), target)

    def test_localhost_url_validation_and_original_value(self):
        request = ScanRequest(
            repository_url="https://github.com/example/repo",
            runtime_url=" http://localhost:5050 ",
        )
        self.assertEqual(request.runtime_url, "http://localhost:5050")

        with self.assertRaises(ValueError):
            ScanRequest(
                repository_url="https://github.com/example/repo",
                runtime_url="file:///etc/passwd",
            )
        with self.assertRaises(ValueError):
            ScanRequest(
                repository_url="https://github.com/example/repo",
                runtime_url="http://user:pass@example.test",
            )

    def test_linux_localhost_container_gets_host_gateway_mapping(self):
        with patch("app.services.zap_service.sys.platform", "linux"):
            command = _docker_command(
                "docker",
                Path("D:/scan-work"),
                "http://localhost:5050",
                "zap-report.json",
            )
        self.assertIn("--add-host", command)
        self.assertIn(f"{HOST_GATEWAY_ALIAS}:host-gateway", command)
        self.assertIn(f"http://{HOST_GATEWAY_ALIAS}:5050", command)

    def test_windows_docker_desktop_uses_builtin_host_alias(self):
        with patch("app.services.zap_service.sys.platform", "win32"):
            command = _docker_command(
                "docker",
                Path("D:/scan-work"),
                "http://localhost:5050",
                "zap-report.json",
            )
        self.assertNotIn("--add-host", command)
        self.assertIn(f"http://{HOST_GATEWAY_ALIAS}:5050", command)


class ZapReportTests(unittest.TestCase):
    def test_report_alerts_normalize_and_restore_localhost_for_display(self):
        original_target = "http://localhost:5050"
        internal_target = f"http://{HOST_GATEWAY_ALIAS}:5050"
        report = {
            "site": [
                {
                    "alerts": [
                        {
                            "alertRef": "10020",
                            "alert": "X-Frame-Options Header Not Set",
                            "riskcode": "2",
                            "desc": "<p>Header is missing.</p>",
                            "solution": "<p>Set the header.</p>",
                            "cweid": "1021",
                            "instances": [{"uri": f"{internal_target}/"}],
                        },
                        {
                            "alertRef": "99999",
                            "alert": "Unrated alert",
                            "riskcode": "unexpected",
                            "instances": [],
                        },
                    ]
                }
            ]
        }

        findings = normalize_zap_report(report, original_target, internal_target)

        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].scanner, "zap")
        self.assertEqual(findings[0].severity, "MEDIUM")
        self.assertEqual(findings[0].file_path, "http://localhost:5050/")
        self.assertEqual(findings[0].cwe, ["CWE-1021"])
        self.assertIn("Header is missing.", findings[0].description)
        self.assertIn("Recommendation: Set the header.", findings[0].description)
        self.assertEqual(findings[1].severity, "INFO")
        self.assertEqual(findings[1].file_path, original_target)

    def test_server_alert_preserves_verified_tornado_version_evidence(self):
        findings = normalize_zap_report(
            {
                "site": [
                    {
                        "alerts": [
                            {
                                "alertRef": "10036-2",
                                "alert": "Server version disclosure",
                                "otherinfo": "Server: TornadoServer/4.5.1",
                                "instances": [
                                    {
                                        "uri": "http://localhost:5050/",
                                        "evidence": "TornadoServer/4.5.1",
                                    }
                                ],
                            },
                            {
                                "alertRef": "10020",
                                "alert": "TornadoServer/4.5.1",
                                "instances": [
                                    {"uri": "http://localhost:5050/", "evidence": "TornadoServer/4.5.1"}
                                ],
                            },
                            {
                                "alertRef": "10036-2",
                                "alert": "TornadoServer/4.5.1",
                                "instances": [{"uri": "http://localhost:5050/"}],
                            },
                        ]
                    }
                ]
            },
            "http://localhost:5050",
        )

        self.assertEqual(findings[0].runtime_technology, "TornadoServer")
        self.assertEqual(findings[0].runtime_version, "4.5.1")
        self.assertEqual(findings[0].runtime_evidence, "TornadoServer/4.5.1")
        self.assertIsNone(findings[1].runtime_technology)
        self.assertIsNone(findings[1].runtime_version)
        self.assertIsNone(findings[2].runtime_technology)

    def test_missing_docker_returns_no_findings(self):
        with patch("app.services.zap_service.shutil.which", return_value=None):
            self.assertEqual(scan_zap_target("http://localhost:5050", Path(".")), [])

    def test_docker_failure_returns_no_findings(self):
        with tempfile.TemporaryDirectory() as work_dir, patch(
            "app.services.zap_service.shutil.which", return_value="docker"
        ), patch(
            "app.services.zap_service.subprocess.run",
            return_value=CompletedProcess(
                args=["docker"], returncode=125, stdout="", stderr="container failed"
            ),
        ) as run:
            findings = scan_zap_target("http://localhost:5050", Path(work_dir))

        self.assertEqual(findings, [])
        self.assertFalse(run.call_args.kwargs["shell"])
        self.assertEqual(run.call_args.kwargs["timeout"], 360)

    def test_valid_json_report_is_read_from_work_directory(self):
        report = {
            "site": [
                {
                    "alerts": [
                        {
                            "alertRef": "10020",
                            "alert": "Header finding",
                            "riskcode": "2",
                            "instances": [{"uri": "https://example.test/"}],
                        }
                    ]
                }
            ]
        }
        with tempfile.TemporaryDirectory() as work_dir, patch(
            "app.services.zap_service.shutil.which", return_value="docker"
        ), patch(
            "app.services.zap_service.subprocess.run",
            side_effect=lambda command, **_kwargs: (
                (Path(work_dir) / "zap-output" / "zap-report.json").write_text(
                    json.dumps(report),
                    encoding="utf-8",
                )
                and CompletedProcess(args=command, returncode=0, stdout="", stderr="")
            ),
        ):
            findings = scan_zap_target("https://example.test", Path(work_dir))

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "10020")


if __name__ == "__main__":
    unittest.main()
