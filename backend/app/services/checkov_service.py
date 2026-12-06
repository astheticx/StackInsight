"""Runs Checkov configuration checks against a repository clone."""

import json
import logging
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.schemas.scan import Finding

CHECKOV_SCAN_TIMEOUT_SECONDS = 180
CHECKOV_SEVERITIES = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "MODERATE": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFO",
}

logger = logging.getLogger(__name__)


def _find_checkov_binary() -> Optional[str]:
    """Return the Checkov executable on PATH, if installed."""
    return shutil.which("checkov")


def _relative_file_path(file_path: str, repo_dir: Path) -> str:
    if not file_path:
        return ""

    path = Path(file_path)
    if not path.is_absolute():
        path = repo_dir / path
    try:
        return path.resolve().relative_to(repo_dir.resolve()).as_posix()
    except (OSError, ValueError):
        return Path(file_path).name


def _line_range(value: Any) -> Tuple[Optional[int], Optional[int]]:
    if not isinstance(value, (list, tuple)) or not value:
        return None, None

    try:
        start = int(value[0])
    except (TypeError, ValueError):
        return None, None
    if start <= 0:
        return None, None

    try:
        end = int(value[1]) if len(value) > 1 else start
    except (TypeError, ValueError):
        end = start
    return start, end if end >= start else start


def _format_code_block(code_block: Any) -> str:
    if isinstance(code_block, str):
        return code_block.strip()[:1200]
    if not isinstance(code_block, list):
        return ""

    lines = []
    for entry in code_block:
        if isinstance(entry, str):
            lines.append(entry)
        elif isinstance(entry, (list, tuple)) and len(entry) >= 2:
            line_number, code = entry[0], entry[1]
            if isinstance(code, str):
                lines.append(f"{line_number}: {code}" if line_number else code)
    return "\n".join(lines).strip()[:1200]


def _check_severity(value: Any) -> str:
    if isinstance(value, str):
        return CHECKOV_SEVERITIES.get(value.strip().upper(), "INFO")
    return "INFO"


def _normalize_failed_check(check: Dict[str, Any], repo_dir: Path) -> Optional[Finding]:
    check_id = check.get("check_id")
    if not isinstance(check_id, str) or not check_id.strip():
        return None

    check_name = check.get("check_name")
    title = check_name.strip() if isinstance(check_name, str) and check_name.strip() else check_id
    check_result = check.get("check_result")
    description_parts = []
    if isinstance(check_result, str) and check_result.strip().upper() != "FAILED":
        description_parts.append(check_result.strip())
    code = _format_code_block(check.get("code_block"))
    if code:
        description_parts.append(f"Failed configuration:\n{code}")
    description = "\n\n".join(description_parts) or "Check failed."

    start_line, end_line = _line_range(check.get("file_line_range"))
    file_path = check.get("file_path")
    file_path = file_path if isinstance(file_path, str) else ""
    resource = check.get("resource")
    guideline = check.get("guideline")

    return Finding(
        scanner="checkov",
        rule_id=check_id,
        title=title,
        description=description[:1600],
        severity=_check_severity(check.get("severity")),
        file_path=_relative_file_path(file_path, repo_dir),
        start_line=start_line,
        end_line=end_line,
        cwe=[],
        owasp=[],
        resource=resource if isinstance(resource, str) else None,
        guideline=guideline if isinstance(guideline, str) else None,
    )


def normalize_checkov_results(output: Any, repo_dir: Path) -> List[Finding]:
    """Normalize failed checks from a Checkov report or list of framework reports."""
    reports = output if isinstance(output, list) else [output]
    findings = []

    for report in reports:
        if not isinstance(report, dict):
            continue
        results = report.get("results") or {}
        if not isinstance(results, dict):
            continue
        failed_checks = results.get("failed_checks") or []
        if not isinstance(failed_checks, list):
            continue

        for check in failed_checks:
            if not isinstance(check, dict):
                continue
            finding = _normalize_failed_check(check, repo_dir)
            if finding is None:
                continue
            findings.append(finding)
    return findings


def scan_checkov_repository(repo_dir: Path) -> List[Finding]:
    """Run Checkov for Dockerfile and GitHub Actions checks; failures return no findings."""
    try:
        binary = _find_checkov_binary()
    except Exception:
        logger.exception("Could not locate Checkov on PATH; skipping IaC checks.")
        return []
    if not binary:
        logger.warning("Checkov is not installed or not available on PATH; skipping IaC checks.")
        return []

    logger.info("Checkov executable resolved to %s", binary)
    command = [
        binary,
        "-d",
        str(repo_dir),
        "--framework",
        "dockerfile",
        "github_actions",
        "-o",
        "json",
    ]
    logger.info("Launching Checkov against repository path %s", repo_dir)
    logger.debug("Checkov command arguments: %r", command)
    try:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=CHECKOV_SCAN_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("Checkov timed out after %s seconds; skipping IaC checks.", CHECKOV_SCAN_TIMEOUT_SECONDS)
        return []
    except OSError as error:
        logger.warning("Could not execute Checkov; skipping IaC checks: %s", error)
        return []
    except Exception:
        logger.exception("Unexpected Checkov execution failure; skipping IaC checks.")
        return []

    logger.info(
        "Checkov process completed with exit code %s (stdout=%d bytes, stderr=%d bytes).",
        process.returncode,
        len(process.stdout or ""),
        len(process.stderr or ""),
    )
    if process.returncode not in (0, 1):
        logger.error(
            "Checkov exited with code %s for repository %s; skipping IaC checks. Full stderr:\n%s",
            process.returncode,
            repo_dir,
            process.stderr.strip() or "(empty)",
        )
        return []

    if not process.stdout.strip():
        logger.warning(
            "Checkov returned empty stdout; skipping IaC checks. stderr: %s",
            process.stderr.strip()[:300],
        )
        return []

    try:
        output = json.loads(process.stdout)
        if not isinstance(output, (dict, list)):
            raise ValueError("Checkov JSON has an unexpected structure.")
        reports = output if isinstance(output, list) else [output]
        failed_count = sum(
            len((report.get("results") or {}).get("failed_checks") or [])
            for report in reports
            if isinstance(report, dict)
            and isinstance(report.get("results") or {}, dict)
        )
        findings = normalize_checkov_results(output, repo_dir)
        logger.info(
            "Checkov parsed %d framework report(s), %d failed check(s), and normalized %d finding(s).",
            len(reports),
            failed_count,
            len(findings),
        )
        if failed_count and not findings:
            logger.warning("Checkov reported failed checks but none could be normalized.")
        return findings
    except (json.JSONDecodeError, ValueError, TypeError, KeyError) as error:
        logger.warning("Checkov returned invalid JSON; skipping IaC checks: %s", error)
        return []
    except Exception:
        logger.exception("Could not normalize Checkov results; skipping IaC checks.")
        return []
