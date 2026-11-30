"""Risk aggregation and prioritized system hardening recommendations."""

from typing import Any

from app.config import SEVERITY_WEIGHTS
from app.models import Finding, ModuleReport


def compute_risk_summary(reports: dict[str, ModuleReport]) -> dict[str, Any]:
    """Aggregate findings across all modules into an overall risk score and hardening plan."""
    all_findings: list[Finding] = []
    for report in reports.values():
        all_findings.extend(report.findings)

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    raw_penalty = 0
    for f in all_findings:
        sev = f.severity.upper()
        counts[sev] = counts.get(sev, 0) + 1
        raw_penalty += SEVERITY_WEIGHTS.get(sev, 0)

    # Security posture score out of 100 (100 = fully hardened, 0 = critical exposure)
    posture_score = max(0, 100 - min(100, raw_penalty))
    if posture_score >= 80:
        grade = "LOW RISK"
    elif posture_score >= 55:
        grade = "MODERATE RISK"
    elif posture_score >= 30:
        grade = "HIGH RISK"
    else:
        grade = "CRITICAL RISK"

    # Prioritized hardening actions (sorted by severity weight)
    priority_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    actionable = [f for f in all_findings if f.severity != "INFO"]
    actionable.sort(key=lambda f: (priority_order.get(f.severity, 9), -f.cvss_estimate))

    hardening_actions = [
        {
            "priority": idx + 1,
            "id": f.id,
            "module": f.module,
            "severity": f.severity,
            "title": f.title,
            "remediation": f.remediation,
        }
        for idx, f in enumerate(actionable[:12])
    ]

    return {
        "posture_score": posture_score,
        "risk_grade": grade,
        "total_findings": len(all_findings),
        "severity_counts": counts,
        "hardening_actions": hardening_actions,
    }
