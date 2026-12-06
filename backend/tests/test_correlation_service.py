import unittest
from unittest.mock import patch

from app.schemas.scan import Finding
from app.services.correlation_service import correlate_findings


def _finding(scanner, rule_id, severity="MEDIUM", **kwargs):
    return Finding(
        scanner=scanner,
        rule_id=rule_id,
        title=kwargs.pop("title", rule_id),
        description=kwargs.pop("description", "finding description"),
        severity=severity,
        file_path=kwargs.pop("file_path", ""),
        **kwargs,
    )


class OsvZapCorrelationTests(unittest.TestCase):
    def test_exact_approved_product_alias_and_version_correlate(self):
        findings = [
            _finding(
                "osv-scanner",
                "CVE-2024-12345",
                "HIGH",
                package_name="tornado",
                package_version="4.5.1",
                ecosystem="PyPI",
                file_path="requirements.txt",
            ),
            _finding(
                "zap",
                "10036-2",
                "INFO",
                file_path="http://localhost:5050/",
                runtime_technology="TornadoServer",
                runtime_version="4.5.1",
                runtime_evidence="TornadoServer/4.5.1",
            ),
        ]
        original = [finding.model_dump() for finding in findings]

        groups = correlate_findings(findings)

        self.assertEqual(len(groups), 1)
        group = groups[0]
        self.assertEqual(group.id, "correlation-001")
        self.assertEqual(group.finding_indices, [0, 1])
        self.assertEqual(group.scanners, ["osv-scanner", "zap"])
        self.assertEqual(group.correlation_score, 100)
        self.assertEqual(group.correlation_level, "VERY_HIGH")
        self.assertTrue(group.runtime_confirmed)
        self.assertEqual(group.priority, "P1")
        self.assertEqual([finding.model_dump() for finding in findings], original)

    def test_version_mismatch_is_not_correlated(self):
        findings = [
            _finding(
                "osv-scanner",
                "CVE-2024-12345",
                package_name="tornado",
                package_version="4.5.0",
                ecosystem="PyPI",
            ),
            _finding(
                "zap",
                "10036-2",
                runtime_technology="TornadoServer",
                runtime_version="4.5.1",
                runtime_evidence="TornadoServer/4.5.1",
            ),
        ]
        self.assertEqual(correlate_findings(findings), [])

    def test_unapproved_product_package_or_ecosystem_is_not_correlated(self):
        zap = _finding(
            "zap",
            "10036-2",
            runtime_technology="SomeServer",
            runtime_version="4.5.1",
            runtime_evidence="SomeServer/4.5.1",
        )
        osv = _finding(
            "osv-scanner",
            "CVE-2024-12345",
            package_name="some-server",
            package_version="4.5.1",
            ecosystem="PyPI",
        )
        self.assertEqual(correlate_findings([osv, zap]), [])

        zap.runtime_technology = "TornadoServer"
        osv.package_name = "tornado"
        osv.ecosystem = "npm"
        self.assertEqual(correlate_findings([osv, zap]), [])

    def test_runtime_rule_without_structured_evidence_is_not_correlated(self):
        findings = [
            _finding(
                "osv-scanner",
                "CVE-2024-12345",
                package_name="tornado",
                package_version="4.5.1",
                ecosystem="PyPI",
            ),
            _finding(
                "zap",
                "10036-2",
                title="TornadoServer/4.5.1",
                runtime_technology="TornadoServer",
                runtime_version="4.5.1",
            ),
        ]
        self.assertEqual(correlate_findings(findings), [])

    def test_title_text_without_structured_evidence_is_not_correlated(self):
        findings = [
            _finding(
                "osv-scanner",
                "CVE-2024-12345",
                package_name="tornado",
                package_version="4.5.1",
                ecosystem="PyPI",
            ),
            _finding(
                "zap",
                "10036-2",
                title="Server reports TornadoServer/4.5.1",
                runtime_technology="TornadoServer",
                runtime_version="4.5.1",
            ),
        ]
        self.assertEqual(correlate_findings(findings), [])

    def test_critical_group_stays_at_p1_after_single_promotion(self):
        findings = [
            _finding(
                "osv-scanner",
                "CVE-2024-12345",
                "CRITICAL",
                package_name="tornado",
                package_version="4.5.1",
                ecosystem="PyPI",
            ),
            _finding(
                "zap",
                "10036",
                "INFO",
                runtime_technology="TornadoServer",
                runtime_version="4.5.1",
                runtime_evidence="TornadoServer/4.5.1",
            ),
        ]
        self.assertEqual(correlate_findings(findings)[0].priority, "P1")

    def test_same_cwe_or_severity_does_not_correlate_semgrep_and_zap(self):
        findings = [
            _finding(
                "semgrep",
                "unmapped.rule",
                "HIGH",
                title="SQL injection in handler",
                file_path="app.py",
                cwe=["CWE-89"],
            ),
            _finding(
                "zap",
                "40018",
                "HIGH",
                title="SQL injection",
                file_path="http://localhost:5050/search",
                cwe=["CWE-89"],
            ),
        ]
        self.assertEqual(correlate_findings(findings), [])


class SemgrepCheckovCorrelationTests(unittest.TestCase):
    def test_verified_checkov_rule_waits_for_a_verified_semgrep_rule_mapping(self):
        findings = [
            _finding(
                "semgrep",
                "python.test.rule",
                "MEDIUM",
                title="Ensure a non-root user is configured",
                file_path="Dockerfile",
                start_line=8,
                end_line=9,
            ),
            _finding(
                "checkov",
                "CKV_DOCKER_3",
                "INFO",
                file_path="Dockerfile",
                start_line=8,
                end_line=9,
            ),
        ]
        self.assertEqual(correlate_findings(findings), [])

    def test_allowlisted_category_and_exact_path_correlate(self):
        findings = [
            _finding(
                "semgrep",
                "test-only.semgrep.container-user",
                "MEDIUM",
                file_path="Dockerfile",
                start_line=8,
                end_line=9,
            ),
            _finding(
                "checkov",
                "CKV_DOCKER_3",
                "INFO",
                file_path="Dockerfile",
                start_line=9,
                end_line=11,
            ),
        ]
        with patch(
            "app.services.correlation_service.SEMGREP_RULE_CATEGORIES",
            {"test-only.semgrep.container-user": "docker-user"},
        ):
            groups = correlate_findings(findings)

        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].correlation_score, 100)
        self.assertEqual(groups[0].correlation_level, "VERY_HIGH")
        self.assertEqual(groups[0].priority, "P2")
        self.assertFalse(groups[0].runtime_confirmed)

    def test_path_or_category_mismatch_rejects_an_allowlisted_pair(self):
        semgrep = _finding(
            "semgrep",
            "test-only.semgrep.container-user",
            "MEDIUM",
            file_path="Dockerfile",
        )
        checkov_path_mismatch = _finding(
            "checkov",
            "CKV_DOCKER_3",
            "INFO",
            file_path="container/Dockerfile",
        )
        checkov_category_mismatch = _finding(
            "checkov",
            "CKV_DOCKER_2",
            "INFO",
            file_path="Dockerfile",
        )
        with patch(
            "app.services.correlation_service.SEMGREP_RULE_CATEGORIES",
            {"test-only.semgrep.container-user": "docker-user"},
        ):
            self.assertEqual(correlate_findings([semgrep, checkov_path_mismatch]), [])
            self.assertEqual(correlate_findings([semgrep, checkov_category_mismatch]), [])

    def test_same_title_cwe_and_severity_alone_never_correlate(self):
        findings = [
            _finding(
                "semgrep",
                "unmapped.semgrep.rule",
                "HIGH",
                title="Ensure HEALTHCHECK exists",
                file_path="Dockerfile",
                cwe=["CWE-693"],
            ),
            _finding(
                "checkov",
                "unmapped.checkov.rule",
                "HIGH",
                title="Ensure HEALTHCHECK exists",
                file_path="Dockerfile",
                cwe=["CWE-693"],
            ),
        ]
        self.assertEqual(correlate_findings(findings), [])


if __name__ == "__main__":
    unittest.main()
