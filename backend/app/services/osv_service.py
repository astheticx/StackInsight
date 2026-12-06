"""Runs OSV-Scanner against a repository clone and normalizes its JSON output."""

import json
import logging
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.schemas.scan import Finding
from cvss import CVSS3, CVSS3Error, CVSS4, CVSS4Error

OSV_SCAN_TIMEOUT_SECONDS = 180
CVSS_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)
CVSS_NUMBER_PATTERN = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*$")

logger = logging.getLogger(__name__)


def _find_osv_binary() -> Optional[str]:
    """Return the OSV-Scanner executable on PATH, if installed."""
    return shutil.which("osv-scanner")


def _relative_source_path(source_path: str, repo_dir: Path) -> str:
    if not source_path:
        return ""

    try:
        return Path(source_path).resolve().relative_to(repo_dir.resolve()).as_posix()
    except (OSError, ValueError):
        return Path(source_path).name


def _primary_vulnerability_id(
    vulnerability: Dict[str, Any],
    groups: List[Dict[str, Any]],
) -> str:
    vuln_ids = {
        value
        for value in [vulnerability.get("id"), *(vulnerability.get("aliases") or [])]
        if isinstance(value, str) and value
    }

    for group in groups:
        group_ids = {
            value for value in group.get("ids", [])
            if isinstance(value, str) and value
        }
        if vuln_ids.intersection(group_ids):
            vuln_ids.update(group_ids)

    cve_ids = sorted(value for value in vuln_ids if CVSS_ID_PATTERN.match(value))
    if cve_ids:
        return cve_ids[0]

    advisory_id = vulnerability.get("id")
    if isinstance(advisory_id, str) and advisory_id:
        return advisory_id
    aliases = vulnerability.get("aliases") or []
    return next((value for value in aliases if isinstance(value, str) and value), "unknown-osv-id")


def _normalize_severity(vulnerability: Dict[str, Any]) -> str:
    database_specific = vulnerability.get("database_specific") or {}
    raw_level = database_specific.get("severity")
    if isinstance(raw_level, str):
        normalized = raw_level.strip().upper()
        if normalized == "CRITICAL":
            return "CRITICAL"
        if normalized == "HIGH":
            return "HIGH"
        if normalized in ("MODERATE", "MEDIUM"):
            return "MEDIUM"
        if normalized == "LOW":
            return "LOW"
        if normalized in ("INFO", "INFORMATIONAL", "NONE", "NEGLIGIBLE"):
            return "INFO"

    scores = []
    for severity in vulnerability.get("severity") or []:
        score = severity.get("score") if isinstance(severity, dict) else None
        if isinstance(score, (int, float)):
            scores.append(float(score))
            continue
        if isinstance(score, str):
            match = CVSS_NUMBER_PATTERN.match(score)
            if match:
                scores.append(float(match.group(1)))
            elif score.startswith("CVSS:3."):
                try:
                    scores.append(float(CVSS3(score).scores()[0]))
                except CVSS3Error:
                    continue
            elif score.startswith("CVSS:4."):
                try:
                    scores.append(float(CVSS4(score).scores()[0]))
                except CVSS4Error:
                    continue

    if scores:
        valid_scores = [score for score in scores if 0 <= score <= 10]
        if not valid_scores:
            return "INFO"
        score = max(valid_scores)
        if score >= 9:
            return "CRITICAL"
        if score >= 7:
            return "HIGH"
        if score >= 4:
            return "MEDIUM"
        if score > 0:
            return "LOW"
    return "INFO"


def _fixed_version(vulnerability: Dict[str, Any], package: Dict[str, Any]) -> Optional[str]:
    affected = vulnerability.get("affected") or []
    for affected_package in affected:
        if not isinstance(affected_package, dict):
            continue
        package_info = affected_package.get("package") or {}
        if (
            package_info.get("name") != package.get("name")
            or package_info.get("ecosystem") != package.get("ecosystem")
        ):
            continue
        for version_range in affected_package.get("ranges") or []:
            for event in version_range.get("events") or []:
                fixed = event.get("fixed")
                if isinstance(fixed, str) and fixed:
                    return fixed
    return None


def normalize_osv_results(output: Dict[str, Any], repo_dir: Path) -> List[Finding]:
    """Convert OSV-Scanner v2 JSON results into generic StackInsight findings."""
    findings = []
    seen = set()

    for result in output.get("results") or []:
        if not isinstance(result, dict):
            continue
        source = result.get("source") or {}
        file_path = _relative_source_path(source.get("path", ""), repo_dir)

        for package_result in result.get("packages") or []:
            if not isinstance(package_result, dict):
                continue
            package = package_result.get("package") or {}
            package_name = package.get("name")
            package_version = package.get("version")
            ecosystem = package.get("ecosystem")
            groups = package_result.get("groups") or []

            for vulnerability in package_result.get("vulnerabilities") or []:
                if not isinstance(vulnerability, dict):
                    continue
                rule_id = _primary_vulnerability_id(vulnerability, groups)
                key = (file_path, package_name, package_version, rule_id)
                if key in seen:
                    continue
                seen.add(key)

                summary = vulnerability.get("summary")
                summary = summary.strip() if isinstance(summary, str) else ""
                title = summary or rule_id
                details = vulnerability.get("details")
                details = details.strip() if isinstance(details, str) else ""
                description_parts = []
                package_label = " ".join(
                    part for part in (package_name, f"({ecosystem})" if ecosystem else "") if part
                )
                if package_label or package_version:
                    description_parts.append(
                        f"Affected dependency: {package_label}"
                        f"{'@' + package_version if package_version else ''}."
                    )
                if details:
                    description_parts.append(details[:1200])
                fixed = _fixed_version(vulnerability, package)
                if fixed:
                    description_parts.append(f"Fixed version: {fixed}.")

                database_specific = vulnerability.get("database_specific") or {}
                cwe_ids = database_specific.get("cwe_ids")
                cwe = (
                    [item for item in cwe_ids if isinstance(item, str)]
                    if isinstance(cwe_ids, list)
                    else []
                )
                findings.append(
                    Finding(
                        scanner="osv-scanner",
                        rule_id=rule_id,
                        title=title[:300],
                        description=" ".join(description_parts)[:2000],
                        severity=_normalize_severity(vulnerability),
                        file_path=file_path,
                        cwe=cwe,
                        owasp=[],
                        package_name=package_name,
                        package_version=package_version,
                        ecosystem=ecosystem,
                        fixed_version=fixed,
                    )
                )
    return findings


def scan_osv_repository(repo_dir: Path) -> List[Finding]:
    """Run OSV-Scanner; log failures and return no OSV findings without raising."""
    binary = _find_osv_binary()
    if not binary:
        logger.warning("OSV-Scanner is not installed or not available on PATH; skipping SCA.")
        return []

    command = [
        binary,
        "scan",
        "source",
        "-r",
        str(repo_dir),
        "--format",
        "json",
    ]
    try:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=OSV_SCAN_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("OSV-Scanner timed out after %s seconds; skipping SCA.", OSV_SCAN_TIMEOUT_SECONDS)
        return []
    except OSError as error:
        logger.warning("Could not execute OSV-Scanner; skipping SCA: %s", error)
        return []
    except Exception:
        logger.exception("Unexpected OSV-Scanner execution failure; skipping SCA.")
        return []

    if process.returncode == 128:
        logger.info("OSV-Scanner found no supported dependency manifests.")
        return []
    if process.returncode not in (0, 1):
        logger.warning(
            "OSV-Scanner exited with code %s; skipping SCA. %s",
            process.returncode,
            process.stderr.strip()[:300],
        )
        return []

    try:
        output = json.loads(process.stdout)
        if not isinstance(output, dict) or not isinstance(output.get("results", []), list):
            raise ValueError("OSV-Scanner JSON has an unexpected structure.")
        return normalize_osv_results(output, repo_dir)
    except (json.JSONDecodeError, ValueError, TypeError, KeyError) as error:
        logger.warning("OSV-Scanner returned invalid JSON; skipping SCA: %s", error)
        return []
    except Exception:
        logger.exception("Could not normalize OSV-Scanner results; skipping SCA.")
        return []
