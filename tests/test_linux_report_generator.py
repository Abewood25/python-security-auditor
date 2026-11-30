
from linux_report_generator import (
    generate_markdown_report,
    save_markdown_report
)


def create_sample_report():
    return {
        "audit_timestamp": "2026-11-28T12:00:00+00:00",
        "operating_system": "Linux",
        "scan_directory": "/tmp/security-lab",
        "audit_status": "COMPLETED",
        "modules": {
            "File Permissions": {
                "status": "COMPLETED",
                "findings": 0
            },
            "Privileged Accounts": {
                "status": "COMPLETED",
                "findings": 0
            },
            "Network Ports": {
                "status": "COMPLETED",
                "findings": 0
            },
            "Authentication Logs": {
                "status": "COMPLETED",
                "findings": 0
            }
        },
        "total_findings": 0,
        "risk_score": 0,
        "risk_level": "LOW",
        "findings": []
    }


def test_clean_security_report(tmp_path):
    report = create_sample_report()

    markdown = generate_markdown_report(report)

    assert "# Linux Security Assessment Report" in markdown
    assert "## Executive Summary" in markdown
    assert "Total Findings: 0" in markdown
    assert "Risk Score: 0" in markdown
    assert "Risk Level: LOW" in markdown
    assert "No security findings detected" in markdown

    output_file = tmp_path / "security_report.md"

    save_markdown_report(report, output_file)

    assert output_file.exists()
    assert output_file.read_text(
        encoding="utf-8"
    ) == markdown


def test_security_report_with_findings():
    report = create_sample_report()

    report["findings"] = [
        {
            "check": "World-writable file",
            "severity": "HIGH",
            "file": "/tmp/insecure.txt",
            "permissions": "0o666",
            "recommendation": (
                "Remove unnecessary write permissions."
            )
        }
    ]

    report["total_findings"] = 1
    report["risk_score"] = 10
    report["risk_level"] = "MEDIUM"
    report["modules"]["File Permissions"]["findings"] = 1

    markdown = generate_markdown_report(report)

    assert "Total Findings: 1" in markdown
    assert "Risk Score: 10" in markdown
    assert "Risk Level: MEDIUM" in markdown
    assert "World-writable file" in markdown
    assert "Severity: HIGH" in markdown
    assert "/tmp/insecure.txt" in markdown
    assert "0o666" in markdown
    assert "Remove unnecessary write permissions." in markdown


def test_incomplete_security_report():
    report = create_sample_report()

    report["audit_status"] = "PARTIAL"
    report["risk_level"] = "UNKNOWN"

    report["modules"]["Network Ports"] = {
        "status": "ERROR",
        "error": "Network collection failed"
    }

    markdown = generate_markdown_report(report)

    assert "Audit Status: PARTIAL" in markdown
    assert "| Network Ports | ERROR | N/A |" in markdown
    assert "WARNING: The audit is incomplete" in markdown
    assert "Risk Level: UNKNOWN" in markdown
    assert "Risk Score: 0 (completed checks only)" in markdown
