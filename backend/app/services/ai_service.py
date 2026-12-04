"""
ai_service.py
Sends normalized Semgrep findings to Google Gemini for AI-assisted
vulnerability analysis. Fully optional — returns original findings
unchanged on any failure.
"""

import json
import logging
import os
from typing import Tuple

from dotenv import load_dotenv

from app.schemas.scan import AIAnalysis

load_dotenv()

logger = logging.getLogger(__name__)

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
AI_REQUEST_TIMEOUT_MS = 35_000
AI_MAX_ATTEMPTS = 2
TRANSIENT_STATUS_CODES = [429, 503, 504]

SEVERITY_PRIORITY = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

SYSTEM_INSTRUCTION = (
    "You are a senior application security engineer. "
    "For each numbered vulnerability finding below, return a JSON array "
    "(same order) of objects with keys:\n"
    '"explanation": 1-2 sentence plain-English description\n'
    '"risk": why this is dangerous, what an attacker could do\n'
    '"recommendation": actionable remediation steps\n'
    '"secure_code": short corrected code snippet, or null if not applicable\n'
    "Be concise."
)


def _build_prompt(findings) -> str:
    """Build a concise batch prompt listing all selected findings."""
    parts = []
    for i, f in enumerate(findings, 1):
        cwe = ", ".join(f.cwe) if f.cwe else "N/A"
        parts.append(
            f"[{i}] {f.severity} | {f.title} | {f.file_path}:{f.start_line}\n"
            f"Rule: {f.rule_id} | CWE: {cwe}\n"
            f"{f.description[:300]}"
        )
    return "\n\n".join(parts)


def _build_thinking_config(model_name: str):
    """Configure minimal/low thinking for short structured JSON output."""
    from google.genai import types

    normalized = model_name.lower().removeprefix("models/")
    if normalized.startswith(("gemini-3.7-", "gemini-3.8-")):
        return types.ThinkingConfig(thinking_level=types.ThinkingLevel.LOW)
    if normalized.startswith("gemini-2.5-"):
        return types.ThinkingConfig(thinking_budget=0)
    return types.ThinkingConfig(thinking_level=types.ThinkingLevel.MINIMAL)


def analyze_findings(findings: list) -> Tuple[list, bool]:
    """
    Analyze findings using Google Gemini.

    Returns (findings_list, ai_available_bool).
    Never raises — returns original findings on any failure.
    """
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    model_name = os.getenv("GEMINI_MODEL", "").strip() or DEFAULT_GEMINI_MODEL

    try:
        raw_max = os.getenv("AI_MAX_FINDINGS", "10").strip()
        max_n = int(raw_max) if raw_max else 10
    except ValueError:
        logger.warning("Invalid AI_MAX_FINDINGS value — using default 10.")
        max_n = 10

    if not api_key:
        logger.info("GEMINI_API_KEY not set — skipping AI analysis.")
        return findings, False

    if not findings or max_n <= 0:
        return findings, False

    try:
        from google import genai
        from google.genai import types

        # Prioritize higher-severity findings, take top N
        indexed = sorted(
            enumerate(findings),
            key=lambda pair: SEVERITY_PRIORITY.get(pair[1].severity, 4),
        )
        selected = indexed[:max_n]

        prompt = _build_prompt([f for _, f in selected])

        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction=SYSTEM_INSTRUCTION,
                response_mime_type="application/json",
                response_schema=list[AIAnalysis],
                temperature=0.2,
                thinking_config=_build_thinking_config(model_name),
                http_options=types.HttpOptions(
                    timeout=AI_REQUEST_TIMEOUT_MS,
                    retry_options=types.HttpRetryOptions(
                        attempts=AI_MAX_ATTEMPTS,
                        initial_delay=1.0,
                        max_delay=2.0,
                        exp_base=2.0,
                        jitter=0.5,
                        http_status_codes=TRANSIENT_STATUS_CODES,
                    ),
                ),
            ),
        )

        if not response.text:
            logger.warning("AI response was empty — skipping.")
            return findings, False

        analyses = json.loads(response.text)
        if not isinstance(analyses, list):
            logger.warning("AI response is not a JSON array — skipping.")
            return findings, False

        # Map results back to original finding indices
        analysis_map = {}
        for pos, (orig_idx, _) in enumerate(selected):
            if pos < len(analyses) and isinstance(analyses[pos], dict):
                a = analyses[pos]
                try:
                    analysis_map[orig_idx] = AIAnalysis(
                        explanation=str(a.get("explanation", "")),
                        risk=str(a.get("risk", "")),
                        recommendation=str(a.get("recommendation", "")),
                        secure_code=a.get("secure_code"),
                    )
                except Exception:
                    continue

        if not analysis_map:
            logger.warning("AI response yielded no valid finding analyses — skipping.")
            return findings, False

        updated = []
        for i, f in enumerate(findings):
            if i in analysis_map:
                updated.append(f.model_copy(update={"ai_analysis": analysis_map[i]}))
            else:
                updated.append(f)

        logger.info(
            "AI analysis completed with %s for %d/%d findings.",
            model_name,
            len(analysis_map),
            len(findings),
        )
        return updated, True

    except Exception as e:
        logger.warning("AI analysis failed (%s): %s", model_name, str(e))
        return findings, False
