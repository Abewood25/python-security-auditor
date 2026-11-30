
from linux_auth import audit_authentication_logs


def test_normal_authentication_activity():
    logs = [
        "Accepted password for testuser",
        "Session opened for testuser",
        "Session closed for testuser"
    ]

    findings = audit_authentication_logs(logs)

    assert len(findings) == 0


def test_single_authentication_failure():
    logs = [
        "Failed password for testuser"
    ]

    findings = audit_authentication_logs(logs)

    assert len(findings) == 1
    assert findings[0]["severity"] == "LOW"
    assert findings[0]["failed_events"] == 1
    assert findings[0]["check"] == (
        "Failed authentication detected"
    )


def test_authentication_threshold():
    logs = [
        "Failed password for testuser"
        for _ in range(4)
    ]

    findings = audit_authentication_logs(logs)

    assert len(findings) == 1
    assert findings[0]["severity"] == "LOW"
    assert findings[0]["failed_events"] == 4

    logs.append(
        "Failed password for testuser"
    )

    findings = audit_authentication_logs(logs)

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["failed_events"] == 5


def test_multiple_authentication_patterns():
    logs = [
        "FAILED PASSWORD for testuser",
        "authentication failure",
        "Invalid user unknownuser",
        "Failed password for testuser",
        "AUTHENTICATION FAILURE",
        "Invalid user unknownadmin",
        "Session opened for testuser"
    ]

    findings = audit_authentication_logs(logs)

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["failed_events"] == 6
    assert findings[0]["check"] == (
        "Repeated authentication failures"
    )
