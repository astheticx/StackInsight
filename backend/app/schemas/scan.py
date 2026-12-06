from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator
from typing import List, Optional

from app.schemas.repository import RepositoryInfo, RepositoryRequest


class ScanRequest(RepositoryRequest):
    runtime_url: Optional[str] = None

    @field_validator("runtime_url")
    @classmethod
    def validate_runtime_url(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None

        value = value.strip()
        parts = urlsplit(value)
        try:
            parts.port
        except ValueError as error:
            raise ValueError("Runtime URL must contain a valid port.") from error
        if (
            parts.scheme.lower() not in {"http", "https"}
            or not parts.hostname
            or any(character.isspace() for character in value)
            or parts.username is not None
            or parts.password is not None
        ):
            raise ValueError("Runtime URL must be an HTTP or HTTPS URL without embedded credentials.")
        return value

class AIAnalysis(BaseModel):
    explanation: str
    risk: str
    recommendation: str
    secure_code: Optional[str] = None


class Finding(BaseModel):
    scanner: str = "semgrep"
    rule_id: str
    title: str
    description: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    file_path: str
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    cwe: List[str] = []
    owasp: List[str] = []
    ai_analysis: Optional[AIAnalysis] = None
    package_name: Optional[str] = None
    package_version: Optional[str] = None
    ecosystem: Optional[str] = None
    fixed_version: Optional[str] = None
    resource: Optional[str] = None
    guideline: Optional[str] = None
    runtime_technology: Optional[str] = None
    runtime_version: Optional[str] = None
    runtime_evidence: Optional[str] = None


class CorrelationGroup(BaseModel):
    id: str
    title: str
    finding_indices: List[int] = Field(default_factory=list)
    scanners: List[str] = Field(default_factory=list)
    correlation_score: int
    correlation_level: str
    evidence: List[str] = Field(default_factory=list)
    runtime_confirmed: bool = False
    priority: str


class SeveritySummary(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class ScanResponse(BaseModel):
    status: str = "completed"
    repository: RepositoryInfo
    runtime_url: Optional[str] = None
    scanner: str = "semgrep"
    total_findings: int = 0
    severity_summary: SeveritySummary
    findings: List[Finding] = []
    correlation_groups: List[CorrelationGroup] = Field(default_factory=list)
    ai_analysis_available: bool = False