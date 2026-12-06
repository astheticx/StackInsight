"""Runs OWASP ZAP's passive baseline scan against an optional runtime target."""

import html
import json
import logging
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, List, Optional
from urllib.parse import urlsplit, urlunsplit

from app.schemas.scan import Finding

ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
ZAP_SCAN_TIMEOUT_SECONDS = 360
HOST_GATEWAY_ALIAS = "host.docker.internal"
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
ZAP_SEVERITIES = {
    "0": "INFO",
    "1": "LOW",
    "2": "MEDIUM",
    "3": "HIGH",
    "4": "CRITICAL",
}
RUNTIME_SERVER_ALERT_ID = "10036"
TORNADO_SERVER_EVIDENCE = re.compile(
    r"(?<![A-Za-z0-9])(?P<technology>TornadoServer)/"
    r"(?P<version>\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.-]+)?)",
    re.IGNORECASE,
)

logger = logging.getLogger(__name__)


def translate_localhost_target(target_url: str) -> str:
    """Make host-loopback targets reachable from the ZAP container."""
    parts = urlsplit(target_url)
    hostname = (parts.hostname or "").rstrip(".").lower()
    if hostname not in LOCAL_HOSTS:
        return target_url

    netloc = HOST_GATEWAY_ALIAS
    if parts.port is not None:
        netloc = f"{netloc}:{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def _strip_html(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = re.sub(r"<[^>]*>", " ", value)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def _user_facing_instance_url(
    instance_url: Any,
    internal_target_url: str,
    original_target_url: str,
) -> str:
    if not isinstance(instance_url, str) or not instance_url:
        return original_target_url

    instance = urlsplit(instance_url)
    internal_target = urlsplit(internal_target_url)
    original_target = urlsplit(original_target_url)
    if (
        instance.hostname
        and internal_target.hostname
        and instance.hostname.lower() == internal_target.hostname.lower()
        and internal_target.hostname.lower() == HOST_GATEWAY_ALIAS
    ):
        authority = original_target.netloc
        return urlunsplit(
            (original_target.scheme, authority, instance.path, instance.query, instance.fragment)
        )
    return instance_url


def _runtime_server_evidence(alert: Dict[str, Any]) -> Optional[Dict[str, str]]:
    alert_id = str(alert.get("alertRef", ""))
    if not (
        alert_id == RUNTIME_SERVER_ALERT_ID
        or (
            alert_id.startswith(f"{RUNTIME_SERVER_ALERT_ID}-")
            and alert_id[len(RUNTIME_SERVER_ALERT_ID) + 1 :].isdigit()
        )
    ):
        return None

    evidence_values = [alert.get("otherinfo")]
    instances = alert.get("instances")
    if isinstance(instances, list):
        for instance in instances:
            if isinstance(instance, dict):
                evidence_values.extend((instance.get("evidence"), instance.get("otherinfo")))

    for value in evidence_values:
        if not isinstance(value, str):
            continue
        match = TORNADO_SERVER_EVIDENCE.search(value)
        if match:
            evidence = match.group(0)
            return {
                "technology": match.group("technology"),
                "version": match.group("version"),
                "evidence": evidence,
            }
    return None


def normalize_zap_report(
    report: Any,
    original_target_url: str,
    internal_target_url: Optional[str] = None,
) -> List[Finding]:
    """Normalize ZAP traditional JSON alerts into generic StackInsight findings."""
    if not isinstance(report, dict):
        return []

    internal_target_url = internal_target_url or original_target_url
    sites = report.get("site")
    if not isinstance(sites, list):
        return []

    findings: List[Finding] = []
    for site in sites:
        if not isinstance(site, dict):
            continue
        alerts = site.get("alerts")
        if not isinstance(alerts, list):
            continue

        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            alert_id = alert.get("alertRef") or alert.get("pluginid")
            if alert_id is None or not str(alert_id).strip():
                continue

            title = alert.get("alert") or alert.get("name") or str(alert_id)
            if not isinstance(title, str):
                title = str(alert_id)
            title = title.strip() or str(alert_id)

            description_parts = [
                part
                for part in (
                    _strip_html(alert.get("desc")),
                    f"Recommendation: {_strip_html(alert.get('solution'))}"
                    if _strip_html(alert.get("solution"))
                    else "",
                )
                if part
            ]
            description = "\n\n".join(description_parts) or "ZAP reported a runtime security alert."

            instances = alert.get("instances")
            first_instance_url = None
            if isinstance(instances, list) and instances:
                first_instance = instances[0]
                if isinstance(first_instance, dict):
                    first_instance_url = first_instance.get("uri")
            location = _user_facing_instance_url(
                first_instance_url,
                internal_target_url,
                original_target_url,
            )

            raw_cwe = alert.get("cweid")
            cwe = []
            if str(raw_cwe or "").isdigit() and int(raw_cwe) > 0:
                cwe = [f"CWE-{int(raw_cwe)}"]
            runtime_evidence = _runtime_server_evidence(alert)

            findings.append(
                Finding(
                    scanner="zap",
                    rule_id=str(alert_id),
                    title=title,
                    description=description[:4000],
                    severity=ZAP_SEVERITIES.get(str(alert.get("riskcode", "")), "INFO"),
                    file_path=location,
                    cwe=cwe,
                    owasp=[],
                    runtime_technology=(
                        runtime_evidence["technology"] if runtime_evidence else None
                    ),
                    runtime_version=runtime_evidence["version"] if runtime_evidence else None,
                    runtime_evidence=runtime_evidence["evidence"] if runtime_evidence else None,
                )
            )
    return findings


def _docker_command(
    docker_binary: str,
    work_dir: Path,
    target_url: str,
    report_name: str,
) -> List[str]:
    internal_target_url = translate_localhost_target(target_url)
    command = [docker_binary, "run", "--rm"]
    if internal_target_url != target_url and sys.platform.startswith("linux"):
        command.extend(["--add-host", f"{HOST_GATEWAY_ALIAS}:host-gateway"])
    command.extend(
        [
            "-v",
            f"{work_dir.resolve()}:/zap/wrk/:rw",
            ZAP_IMAGE,
            "zap-baseline.py",
            "-t",
            internal_target_url,
            "-m",
            "1",
            "-I",
            "-J",
            report_name,
        ]
    )
    return command


def scan_zap_target(target_url: str, work_dir: Path) -> List[Finding]:
    """Run ZAP Baseline in Docker; return no extra findings on scanner failure."""
    docker_binary = shutil.which("docker")
    if not docker_binary:
        logger.warning("Docker is unavailable; skipping ZAP runtime scan.")
        return []

    report_name = "zap-report.json"
    report_dir = work_dir / "zap-output"
    report_path = report_dir / report_name
    try:
        report_dir.mkdir(parents=True, exist_ok=True)
        if report_path.exists():
            report_path.unlink()
    except OSError as error:
        logger.warning("Could not prepare the ZAP report directory: %s", error)
        return []

    internal_target_url = translate_localhost_target(target_url)
    command = _docker_command(docker_binary, report_dir, target_url, report_name)
    logger.info(
        "Launching ZAP Baseline for runtime target %s (container target %s).",
        target_url,
        internal_target_url,
    )
    try:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=ZAP_SCAN_TIMEOUT_SECONDS,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("ZAP Baseline timed out after %s seconds.", ZAP_SCAN_TIMEOUT_SECONDS)
        return []
    except OSError as error:
        logger.warning("Could not launch the ZAP Docker container: %s", error)
        return []

    if process.returncode not in (0, 1, 2):
        logger.error(
            "ZAP Baseline failed with exit code %s. stderr: %s",
            process.returncode,
            (process.stderr or "").strip()[:2000],
        )
        return []
    if not report_path.is_file():
        logger.warning(
            "ZAP Baseline returned exit code %s but did not create report %s. stdout: %s stderr: %s",
            process.returncode,
            report_path,
            (process.stdout or "").strip()[-3000:],
            (process.stderr or "").strip()[:1000],
        )
        return []

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        logger.warning("Could not read the ZAP JSON report: %s", error)
        return []

    findings = normalize_zap_report(report, target_url, internal_target_url)
    logger.info("ZAP Baseline normalized %d finding(s).", len(findings))
    return findings
