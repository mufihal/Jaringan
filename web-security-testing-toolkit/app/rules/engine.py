"""Menggabungkan hasil pemeriksaan mentah dengan katalog menjadi temuan."""

from dataclasses import dataclass

from app.rules.catalog import RULES

PASS, NOT_PRESENT, MISCONFIGURED = "pass", "not_present", "misconfigured"
NOT_APPLICABLE, COULD_NOT_VERIFY = "not_applicable", "could_not_verify"
PROBLEMS = (NOT_PRESENT, MISCONFIGURED)


@dataclass(frozen=True)
class Check:
    """Hasil satu aturan. `severity` hanya diisi bila berbeda dari bawaan katalog."""

    rule_id: str
    status: str
    evidence: str
    severity: str | None = None


def to_finding(check: Check) -> dict:
    """Dampak dan rekomendasi hanya diisi untuk temuan yang perlu ditindaklanjuti."""
    rule = RULES[check.rule_id]
    problem = check.status in PROBLEMS
    return {
        "rule_id": rule.rule_id,
        "title": rule.title,
        "status": check.status,
        "severity": (check.severity or rule.severity) if problem else "info",
        "evidence": check.evidence,
        "impact": rule.impact if problem else "",
        "recommendation": rule.recommendation if problem else "",
    }
