"""Transparent Risk Assessment Engine (0-100 risk score and overall posture score)."""

from __future__ import annotations

from typing import Any


SEVERITY_ORDER = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
}

BASE_SEVERITY_SCORE = {
    "Critical": 85.0,
    "High": 65.0,
    "Medium": 42.0,
    "Low": 22.0,
    "Informational": 6.0,
}

EXPOSURE_ADJUSTMENT = {
    "internet_confirmed": 10.0,
    "internet_potential": 5.0,
    "cross_account": 4.0,
    "account_wide": 3.0,
    "internal": 0.0,
    "none": -5.0,
}

IMPACT_ADJUSTMENT = {
    "account_takeover": 5.0,
    "data_exposure": 4.0,
    "privilege_escalation": 4.0,
    "lateral_movement": 2.0,
    "visibility_loss": 1.0,
    "hardening": -2.0,
}

EXPLOITABILITY_ADJUSTMENT = {
    "trivial": 4.0,
    "low_complexity": 2.0,
    "moderate": 0.0,
    "conditional": -8.0,
    "mitigated": -14.0,
    "limited": -4.0,
}

SECURITY_SCORE_DEDUCTION = {
    "Critical": 14.0,
    "High": 7.5,
    "Medium": 3.5,
    "Low": 1.2,
    "Informational": 0.0,
}


def calculate_finding_risk(
    severity: str,
    outcome: str,
    exposure_type: str = "internal",
    impact_category: str = "hardening",
    exploitability: str = "moderate",
) -> tuple[float, dict[str, Any]]:
    """Compute a transparent 0-100 risk score and factor breakdown for one finding.

    PASS and NOT_APPLICABLE checks always receive a 0 risk score.
    UNKNOWN and ERROR checks do NOT receive 0 as if safe; they receive a
    visibility/coverage note score of None-equivalent (0 for ranking or small marker).
    """
    if outcome in {"PASS", "NOT_APPLICABLE"}:
        return 0.0, {
            "base_severity": 0.0,
            "exposure_adjustment": 0.0,
            "impact_adjustment": 0.0,
            "exploitability_adjustment": 0.0,
            "exposure_type": exposure_type,
            "impact_category": impact_category,
            "exploitability": exploitability,
            "formula": "PASS / NOT_APPLICABLE -> 0.0",
        }

    if outcome in {"UNKNOWN", "ERROR"}:
        return 15.0, {
            "base_severity": 15.0,
            "exposure_adjustment": 0.0,
            "impact_adjustment": 0.0,
            "exploitability_adjustment": 0.0,
            "exposure_type": "unknown",
            "impact_category": "visibility_loss",
            "exploitability": "limited",
            "formula": f"{outcome} check cannot be treated as safe -> baseline review score 15.0",
        }

    base = BASE_SEVERITY_SCORE.get(severity, 30.0)
    exp_adj = EXPOSURE_ADJUSTMENT.get(exposure_type, 0.0)
    imp_adj = IMPACT_ADJUSTMENT.get(impact_category, 0.0)
    expl_adj = EXPLOITABILITY_ADJUSTMENT.get(exploitability, 0.0)

    raw_score = base + exp_adj + imp_adj + expl_adj
    final_score = round(max(1.0, min(100.0, raw_score)), 1)

    return final_score, {
        "base_severity": base,
        "exposure_adjustment": exp_adj,
        "impact_adjustment": imp_adj,
        "exploitability_adjustment": expl_adj,
        "exposure_type": exposure_type,
        "impact_category": impact_category,
        "exploitability": exploitability,
        "formula": f"clamp({base} + {exp_adj:+} + {imp_adj:+} + {expl_adj:+}, 1, 100) = {final_score}",
    }


def calculate_overall_security_score(findings: list[dict[str, Any]]) -> tuple[float, dict[str, Any]]:
    """Calculate the overall cloud security posture score (0-100).

    Combines:
    - Severity-weighted deductions from FAIL findings (capped per severity band so
      large accounts don't collapse to 0 from repeated low findings)
    - Check pass ratio
    - Honest coverage penalty for UNKNOWN/ERROR checks (never treats failed API calls as PASS)
    """
    if not findings:
        return 0.0, {
            "status": "no_checks_evaluated",
            "starting_score": 100.0,
            "severity_penalty": 0.0,
            "coverage_penalty": 0.0,
            "pass_rate": 0.0,
            "final_score": 0.0,
            "note": "No security checks were evaluated.",
        }

    applicable = [f for f in findings if f.get("outcome") != "NOT_APPLICABLE"]
    if not applicable:
        return 100.0, {
            "status": "not_applicable",
            "starting_score": 100.0,
            "severity_penalty": 0.0,
            "coverage_penalty": 0.0,
            "pass_rate": 100.0,
            "final_score": 100.0,
            "note": "All evaluated checks were not applicable.",
        }

    passed = sum(1 for f in applicable if f.get("outcome") == "PASS")
    failed = [f for f in applicable if f.get("outcome") == "FAIL"]
    incomplete = sum(1 for f in applicable if f.get("outcome") in {"UNKNOWN", "ERROR"})

    deductions_by_sev = {"Critical": 0.0, "High": 0.0, "Medium": 0.0, "Low": 0.0, "Informational": 0.0}
    caps = {"Critical": 45.0, "High": 30.0, "Medium": 16.0, "Low": 8.0, "Informational": 0.0}

    for f in failed:
        sev = f.get("severity", "Low")
        deductions_by_sev[sev] = deductions_by_sev.get(sev, 0.0) + SECURITY_SCORE_DEDUCTION.get(sev, 1.0)

    capped_deductions = {
        sev: round(min(val, caps[sev]), 2) for sev, val in deductions_by_sev.items()
    }
    severity_penalty = round(sum(capped_deductions.values()), 2)

    # Coverage penalty reflects blind spots caused by AccessDenied or API errors
    incomplete_ratio = incomplete / len(applicable)
    coverage_penalty = round(min(incomplete_ratio * 25.0, 20.0), 2)

    pass_rate = round((passed / len(applicable)) * 100.0, 1)
    final_score = round(max(0.0, min(100.0, 100.0 - severity_penalty - coverage_penalty)), 1)

    grade = (
        "A" if final_score >= 90
        else "B" if final_score >= 80
        else "C" if final_score >= 65
        else "D" if final_score >= 45
        else "F"
    )

    return final_score, {
        "starting_score": 100.0,
        "severity_penalty": severity_penalty,
        "deductions_by_severity": capped_deductions,
        "coverage_penalty": coverage_penalty,
        "incomplete_checks": incomplete,
        "pass_rate": pass_rate,
        "grade": grade,
        "final_score": final_score,
        "note": (
            "Score starts at 100 and applies capped severity-weighted deductions for FAIL "
            "findings plus a coverage penalty for UNKNOWN/ERROR checks."
        ),
    }
