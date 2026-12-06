"""
semgrep_service.py
Runs Semgrep security scans on a temporarily cloned GitHub repository.
Handles lifecycle, execution security, error states, and cleanup.
"""

import json
import logging
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import HTTPException
from app.services.repository_service import parse_github_url, CLONE_TIMEOUT_SECONDS, cleanup_directory
from app.services.normalization_service import normalize_semgrep_results, summarize_findings

SEMGREP_SCAN_TIMEOUT_SECONDS = 180
logger = logging.getLogger(__name__)


def _scan_temp_directory_parent() -> Optional[Path]:
    if sys.platform == "win32":
        return Path(__file__).resolve().parents[3]
    return None


def _create_scan_temp_directory() -> str:
    parent = _scan_temp_directory_parent()
    options = {"prefix": "stackinsight_scan_"}
    if parent is not None:
        options["dir"] = str(parent)
    tmp_dir = tempfile.mkdtemp(**options)
    logger.info("Created temporary scan directory at %s", tmp_dir)
    return tmp_dir


def _find_semgrep_binary() -> str:
    """Find the semgrep executable in the active Python environment or PATH."""
    py_dir = Path(sys.executable).parent
    for candidate in ("semgrep.exe", "semgrep"):
        p = py_dir / candidate
        if p.is_file():
            return str(p)

    which_path = shutil.which("semgrep")
    if which_path:
        return which_path

    raise HTTPException(
        status_code=500,
        detail="Semgrep is not installed or not available on PATH.",
    )


def _clone_repo(canonical_url: str, target_dir: Path) -> None:
    """Shallow clones the repository with safety checks."""
    try:
        subprocess.run(["git", "--version"], check=True, capture_output=True, timeout=10)
    except FileNotFoundError:
        raise HTTPException(
            status_code=500,
            detail="Git is not installed or not available on PATH.",
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=500, detail="Git command timed out.")

    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", canonical_url, str(target_dir)],
            capture_output=True,
            text=True,
            timeout=CLONE_TIMEOUT_SECONDS,
        )
        if result.returncode != 0:
            stderr = result.stderr.strip()
            if "Repository not found" in stderr or "not found" in stderr.lower():
                raise HTTPException(
                    status_code=404,
                    detail=f"Repository '{canonical_url}' not found. It may be private or does not exist.",
                )
            if "Authentication failed" in stderr or "could not read" in stderr.lower():
                raise HTTPException(
                    status_code=403,
                    detail="Repository is private. Only public repositories are supported.",
                )
            raise HTTPException(
                status_code=502,
                detail=f"Failed to clone repository: {stderr[:300]}",
            )
        if not target_dir.exists():
            raise HTTPException(
                status_code=502,
                detail="Clone appeared to succeed but directory was not created.",
            )
    except subprocess.TimeoutExpired:
        raise HTTPException(
            status_code=504,
            detail=f"Cloning repository timed out after {CLONE_TIMEOUT_SECONDS} seconds.",
        )


def _run_semgrep(semgrep_bin: str, target_dir: Path) -> Dict[str, Any]:
    """
    Executes Semgrep scan using subprocess (never shell=True) and returns parsed JSON.
    """
    cmd = [
        semgrep_bin,
        "scan",
        "--config",
        "auto",
        "--json",
        str(target_dir),
    ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=SEMGREP_SCAN_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(
            status_code=504,
            detail=f"Semgrep security scan timed out after {SEMGREP_SCAN_TIMEOUT_SECONDS} seconds.",
        )
    except Exception as e:
        raise HTTPException(
            status_code=502,
            detail=f"Failed to execute Semgrep process: {str(e)}",
        )

    output = proc.stdout.strip()
    if not output:
        stderr_sample = proc.stderr.strip()[:300]
        raise HTTPException(
            status_code=502,
            detail=f"Semgrep produced empty output. Stderr: {stderr_sample}",
        )

    try:
        parsed = json.loads(output)
    except json.JSONDecodeError as e:
        raise HTTPException(
            status_code=502,
            detail=f"Malformed JSON received from Semgrep: {str(e)}",
        )

    return parsed


def scan_repository(repository_url: str, runtime_url: Optional[str] = None) -> Dict[str, Any]:
    """
    Coordinates the full Semgrep scan lifecycle:
    1. Validates the GitHub URL
    2. Creates a temporary directory
    3. Shallow-clones the repo
    4. Executes Semgrep with auto rules
    5. Normalizes findings into StackInsight models
    6. Ensures complete cleanup of the temporary clone
    """
    owner, repo_name, canonical_url = parse_github_url(repository_url)
    semgrep_bin = _find_semgrep_binary()

    tmp_dir = _create_scan_temp_directory()
    clone_path = Path(tmp_dir) / repo_name
    logger.info("Cloning repository for scanning to %s", clone_path)

    try:
        _clone_repo(canonical_url, clone_path)
        raw_semgrep_output = _run_semgrep(semgrep_bin, clone_path)
        raw_results = raw_semgrep_output.get("results", [])
        findings, _ = normalize_semgrep_results(raw_results, clone_path)

        # OSV runs on the same clone; its service degrades to no extra findings on failure.
        try:
            from app.services.osv_service import scan_osv_repository
            findings.extend(scan_osv_repository(clone_path))
        except Exception:
            logger.exception("Unexpected OSV-Scanner integration failure; returning Semgrep findings.")

        try:
            from app.services.checkov_service import scan_checkov_repository
            logger.info("Starting Checkov on the existing repository clone.")
            checkov_findings = scan_checkov_repository(clone_path)
            findings.extend(checkov_findings)
            logger.info(
                "Merged %d Checkov finding(s); unified finding count is %d.",
                len(checkov_findings),
                len(findings),
            )
        except Exception:
            logger.exception("Unexpected Checkov integration failure; returning available scanner findings.")

        if runtime_url:
            try:
                from app.services.zap_service import scan_zap_target
                zap_findings = scan_zap_target(runtime_url, Path(tmp_dir))
                findings.extend(zap_findings)
                logger.info(
                    "Merged %d ZAP finding(s); unified finding count is %d.",
                    len(zap_findings),
                    len(findings),
                )
            except Exception:
                logger.exception("Unexpected ZAP integration failure; returning available scanner findings.")

        correlation_groups = []
        try:
            from app.services.correlation_service import correlate_findings
            correlation_groups = correlate_findings(findings)
            logger.info("Generated %d deterministic correlation group(s).", len(correlation_groups))
        except Exception:
            logger.exception("Finding correlation failed; returning ungrouped scanner findings.")

        severity_summary = summarize_findings(findings)

        # Phase 4: AI-assisted vulnerability analysis (graceful fallback)
        ai_available = False
        try:
            from app.services.ai_service import analyze_findings as ai_analyze
            findings, ai_available = ai_analyze(findings)
        except Exception:
            pass

        return {
            "status": "completed",
            "repository": {
                "owner": owner,
                "name": repo_name,
                "url": canonical_url,
            },
            "runtime_url": runtime_url,
            "scanner": (
                "semgrep + osv-scanner + checkov + zap"
                if runtime_url
                else "semgrep + osv-scanner + checkov"
            ),
            "total_findings": len(findings),
            "severity_summary": severity_summary.model_dump(),
            "findings": [f.model_dump() for f in findings],
            "correlation_groups": [group.model_dump() for group in correlation_groups],
            "ai_analysis_available": ai_available,
        }
    finally:
        cleanup_directory(tmp_dir)