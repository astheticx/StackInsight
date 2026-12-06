"""Deterministic, high-confidence cross-scanner finding correlation."""

from pathlib import PurePosixPath
from typing import Dict, List, Tuple

from app.schemas.scan import CorrelationGroup, Finding

# Keep empty until a real normalized Semgrep rule ID is verified for a category.
SEMGREP_RULE_CATEGORIES: Dict[str, str] = {}
CHECKOV_RULE_CATEGORIES = {
    "CKV_DOCKER_2": "docker-healthcheck",
    "CKV_DOCKER_3": "docker-user",
}
RUNTIME_PACKAGE_ALIASES = {
    "tornadoserver": ("pypi", "tornado"),
}
SEVERITY_PRIORITY = {
    "CRITICAL": "P1",
    "HIGH": "P2",
    "MEDIUM": "P3",
    "LOW": "P4",
    "INFO": "P5",
}
CORRELATION_SCORE_THRESHOLD = 90


def _normalized_path(value: str) -> str:
    path = PurePosixPath(value.replace("\\", "/")).as_posix()
    while path.startswith("./"):
        path = path[2:]
    return "" if path == "." else path


def _line_ranges_overlap(left: Finding, right: Finding) -> bool:
    if (
        left.start_line is None
        or left.end_line is None
        or right.start_line is None
        or right.end_line is None
    ):
        return False
    return left.start_line <= right.end_line and right.start_line <= left.end_line


def _highest_original_priority(findings: List[Finding], indices: List[int]) -> str:
    priorities = [
        SEVERITY_PRIORITY.get((findings[index].severity or "").upper(), "P5")
        for index in indices
    ]
    return min(priorities, key=lambda value: int(value[1:]))


def _promoted_priority(base_priority: str, correlation_level: str, runtime_confirmed: bool) -> str:
    if not runtime_confirmed and correlation_level not in {"HIGH", "VERY_HIGH"}:
        return base_priority
    return f"P{max(1, int(base_priority[1:]) - 1)}"


def _make_group(
    findings: List[Finding],
    *,
    title: str,
    indices: List[int],
    score: int,
    evidence: List[str],
    runtime_confirmed: bool,
) -> CorrelationGroup:
    ordered_indices = sorted(set(indices))
    scanners = sorted({findings[index].scanner for index in ordered_indices})
    level = "VERY_HIGH" if score >= 95 else "HIGH"
    priority = _promoted_priority(
        _highest_original_priority(findings, ordered_indices),
        level,
        runtime_confirmed,
    )
    return CorrelationGroup(
        id="",
        title=title,
        finding_indices=ordered_indices,
        scanners=scanners,
        correlation_score=score,
        correlation_level=level,
        evidence=evidence,
        runtime_confirmed=runtime_confirmed,
        priority=priority,
    )


def _semgrep_checkov_groups(findings: List[Finding]) -> List[CorrelationGroup]:
    candidates: Dict[Tuple[str, str], Dict[str, List[int]]] = {}
    for semgrep_index, semgrep_finding in enumerate(findings):
        if semgrep_finding.scanner != "semgrep":
            continue
        category = SEMGREP_RULE_CATEGORIES.get(semgrep_finding.rule_id)
        path = _normalized_path(semgrep_finding.file_path)
        if not category or not path:
            continue

        for checkov_index, checkov_finding in enumerate(findings):
            if checkov_finding.scanner != "checkov":
                continue
            if CHECKOV_RULE_CATEGORIES.get(checkov_finding.rule_id) != category:
                continue
            if _normalized_path(checkov_finding.file_path) != path:
                continue
            if (
                semgrep_finding.resource
                and checkov_finding.resource
                and semgrep_finding.resource != checkov_finding.resource
            ):
                continue
            candidate = candidates.setdefault(
                (path, category),
                {"semgrep": [], "checkov": []},
            )
            candidate["semgrep"].append(semgrep_index)
            candidate["checkov"].append(checkov_index)

    groups = []
    for (path, category), candidate in candidates.items():
        indices = sorted(set(candidate["semgrep"] + candidate["checkov"]))
        overlap = any(
            _line_ranges_overlap(findings[semgrep_index], findings[checkov_index])
            for semgrep_index in candidate["semgrep"]
            for checkov_index in candidate["checkov"]
        )
        score = 100 if overlap else 90
        evidence = [
            f"Exact repository-relative file path: {path}",
            f"Curated rule category match: {category}",
        ]
        if overlap:
            evidence.append("Available Semgrep and Checkov line ranges overlap.")
        groups.append(
            _make_group(
                findings,
                title=f"{category.replace('-', ' ').title()} configuration finding",
                indices=indices,
                score=score,
                evidence=evidence,
                runtime_confirmed=False,
            )
        )
    return groups


def _osv_zap_groups(findings: List[Finding]) -> List[CorrelationGroup]:
    groups = []
    for zap_index, zap_finding in enumerate(findings):
        if (
            zap_finding.scanner != "zap"
            or not (
                zap_finding.rule_id == "10036"
                or (
                    zap_finding.rule_id.startswith("10036-")
                    and zap_finding.rule_id[6:].isdigit()
                )
            )
            or not zap_finding.runtime_technology
            or not zap_finding.runtime_version
            or not zap_finding.runtime_evidence
        ):
            continue

        alias = RUNTIME_PACKAGE_ALIASES.get(zap_finding.runtime_technology.casefold())
        if not alias:
            continue
        expected_ecosystem, expected_package = alias
        matching_osv_indices = []
        for osv_index, osv_finding in enumerate(findings):
            if osv_finding.scanner != "osv-scanner":
                continue
            if not osv_finding.package_name or not osv_finding.package_version:
                continue
            if osv_finding.ecosystem is None:
                continue
            if osv_finding.ecosystem.casefold() != expected_ecosystem:
                continue
            if osv_finding.package_name.casefold() != expected_package:
                continue
            if osv_finding.package_version.strip() != zap_finding.runtime_version.strip():
                continue
            matching_osv_indices.append(osv_index)

        if not matching_osv_indices:
            continue

        indices = [zap_index, *matching_osv_indices]
        groups.append(
            _make_group(
                findings,
                title=(
                    f"Runtime-confirmed vulnerable component "
                    f"{expected_package}@{zap_finding.runtime_version}"
                ),
                indices=indices,
                score=100,
                evidence=[
                    f"ZAP server evidence: {zap_finding.runtime_evidence}",
                    f"Approved product/package alias: {zap_finding.runtime_technology} -> "
                    f"{expected_package} ({expected_ecosystem})",
                    f"Exact runtime and OSV package version match: "
                    f"{zap_finding.runtime_version}",
                ],
                runtime_confirmed=True,
            )
        )
    return groups


def correlate_findings(findings: List[Finding]) -> List[CorrelationGroup]:
    """Return only deterministic groups meeting the v1 evidence threshold."""
    groups = _semgrep_checkov_groups(findings) + _osv_zap_groups(findings)
    groups = [
        group for group in groups
        if group.correlation_score >= CORRELATION_SCORE_THRESHOLD
    ]
    groups.sort(key=lambda group: (group.finding_indices, group.title, group.scanners))
    return [
        group.model_copy(update={"id": f"correlation-{index:03d}"})
        for index, group in enumerate(groups, start=1)
    ]
