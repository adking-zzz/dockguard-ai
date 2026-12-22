"""Baseline risk estimates for custom rules; not CVSS or contextual exploitability."""

# Likelihood, impact, rationale. Values are project-defined assumptions.
PROFILES = {
    "CODE-001": (4, 4, "Literal password may be exposed through source access."),
    "CODE-002": (4, 4, "Literal key may enable unauthorized service access."),
    "CODE-003": (4, 4, "Literal token may enable unauthorized authentication."),
    "DOCKER-001": (3, 5, "Elevated privileges may amplify a container compromise."),
    "DOCKER-002": (3, 3, "Uncontrolled base versions reduce build reproducibility."),
    "DOCKER-003": (4, 4, "Broad file permissions may enable unauthorized modification."),
    "DOCKER-004": (4, 4, "Literal credentials may persist in image metadata or layers."),
}


def risk_level(score):
    if score >= 20:
        return "CRITICAL"
    if score >= 12:
        return "HIGH"
    if score >= 5:
        return "MEDIUM"
    return "LOW"


def assess(rule_id):
    likelihood, impact, rationale = PROFILES[rule_id]
    score = likelihood * impact
    return {
        "severity": risk_level(score),
        "assessment": {
            "method": "baseline-risk-matrix-v1",
            "likelihood": likelihood, "impact": impact,
            "score": score, "rationale": rationale,
        },
    }
