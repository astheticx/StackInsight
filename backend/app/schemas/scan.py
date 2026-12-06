from pydantic import BaseModel
from typing import List, Optional
from app.schemas.repository import RepositoryInfo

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


class SeveritySummary(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class ScanResponse(BaseModel):
    status: str = "completed"
    repository: RepositoryInfo
    scanner: str = "semgrep"
    total_findings: int = 0
    severity_summary: SeveritySummary
    findings: List[Finding] = []
    ai_analysis_available: bool = False