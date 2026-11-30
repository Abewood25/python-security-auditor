
from unittest.mock import patch

from full_linux_audit import run_full_linux_audit


def test_successful_full_linux_audit():
    with (
        patch(
            "full_linux_audit.audit_file_permissions",
            return_value=[]
        ),
        patch(
            "full_linux_audit.audit_root_accounts",
            return_value=[]
        ),
        patch(
            "full_linux_audit.get_listening_ports",
            return_value=[]
        ),
        patch(
            "full_linux_audit.get_authentication_logs",
            return_value=[]
        )
    ):
        report = run_full_linux_audit()

    assert report["audit_status"] == "COMPLETED"
    assert report["total_findings"] == 0
    assert report["risk_score"] == 0
    assert report["risk_level"] == "LOW"

    assert len(report["modules"]) == 4

    assert all(
        module["status"] == "COMPLETED"
        for module in report["modules"].values()
    )


def test_security_module_failure_handling():
    simulated_finding = {
        "check": "World-writable file",
        "severity": "HIGH",
        "file": "/tmp/insecure.txt",
        "permissions": "0o666",
        "recommendation": "Restrict file permissions."
    }

    with (
        patch(
            "full_linux_audit.audit_file_permissions",
            return_value=[simulated_finding]
        ),
        patch(
            "full_linux_audit.audit_root_accounts",
            return_value=[]
        ),
        patch(
            "full_linux_audit.get_listening_ports",
            side_effect=RuntimeError(
                "Network collection failed"
            )
        ),
        patch(
            "full_linux_audit.get_authentication_logs",
            return_value=[]
        )
    ):
        report = run_full_linux_audit()

    assert report["audit_status"] == "PARTIAL"

    assert (
        report["modules"]["Network Ports"]["status"]
        == "ERROR"
    )

    assert (
        "Network collection failed"
        in report["modules"]["Network Ports"]["error"]
    )

    assert (
        report["modules"]["File Permissions"]["status"]
        == "COMPLETED"
    )

    assert (
        report["modules"]["Privileged Accounts"]["status"]
        == "COMPLETED"
    )

    assert (
        report["modules"]["Authentication Logs"]["status"]
        == "COMPLETED"
    )


def test_partial_audit_without_findings():
    with (
        patch(
            "full_linux_audit.audit_file_permissions",
            return_value=[]
        ),
        patch(
            "full_linux_audit.audit_root_accounts",
            return_value=[]
        ),
        patch(
            "full_linux_audit.get_listening_ports",
            side_effect=RuntimeError(
                "Network collection failed"
            )
        ),
        patch(
            "full_linux_audit.get_authentication_logs",
            return_value=[]
        )
    ):
        report = run_full_linux_audit()

    assert report["audit_status"] == "PARTIAL"
    assert report["total_findings"] == 0
    assert report["risk_score"] == 0
    assert report["risk_level"] == "UNKNOWN"


def test_all_security_modules_fail():
    with (
        patch(
            "full_linux_audit.audit_file_permissions",
            side_effect=RuntimeError("File scan failed")
        ),
        patch(
            "full_linux_audit.audit_root_accounts",
            side_effect=RuntimeError("Account scan failed")
        ),
        patch(
            "full_linux_audit.get_listening_ports",
            side_effect=RuntimeError("Network scan failed")
        ),
        patch(
            "full_linux_audit.get_authentication_logs",
            side_effect=RuntimeError("Log scan failed")
        )
    ):
        report = run_full_linux_audit()

    assert report["audit_status"] == "PARTIAL"
    assert report["risk_level"] == "UNKNOWN"
    assert report["total_findings"] == 0
    assert report["risk_score"] == 0

    assert all(
        module["status"] == "ERROR"
        for module in report["modules"].values()
    )
