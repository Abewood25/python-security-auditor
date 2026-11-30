
from full_linux_audit import (
    calculate_risk_score,
    determine_risk_level
)


def test_no_security_findings():
    findings = []

    score = calculate_risk_score(findings)

    assert score == 0
    assert determine_risk_level(score) == "LOW"


def test_individual_severity_weights():
    assert calculate_risk_score(
        [{"severity": "LOW"}]
    ) == 1

    assert calculate_risk_score(
        [{"severity": "MEDIUM"}]
    ) == 5

    assert calculate_risk_score(
        [{"severity": "HIGH"}]
    ) == 10


def test_combined_security_risk_score():
    findings = [
        {"severity": "HIGH"},
        {"severity": "HIGH"},
        {"severity": "MEDIUM"},
        {"severity": "MEDIUM"},
        {"severity": "LOW"}
    ]

    score = calculate_risk_score(findings)

    assert score == 31
    assert determine_risk_level(score) == "CRITICAL"


def test_risk_classification_boundaries():
    expected_results = {
        0: "LOW",
        9: "LOW",
        10: "MEDIUM",
        19: "MEDIUM",
        20: "HIGH",
        29: "HIGH",
        30: "CRITICAL",
        31: "CRITICAL",
        100: "CRITICAL"
    }

    for score, expected_level in expected_results.items():
        assert determine_risk_level(score) == expected_level
