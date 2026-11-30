import os
import json
import stat
import subprocess
import sys

from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]



@pytest.fixture
def generated_reports(tmp_path):
    script = PROJECT_ROOT / "full_linux_audit.py"

    test_home = tmp_path / "home"
    test_home.mkdir()

    scan_directory = test_home / "linux-security-lab"
    scan_directory.mkdir()

    secure_file = scan_directory / "secure_test.txt"
    secure_file.write_text(
        "Automated security test",
        encoding="utf-8"
    )
    secure_file.chmod(0o600)

    test_environment = os.environ.copy()
    test_environment["HOME"] = str(test_home)

    result = subprocess.run(
        [sys.executable, str(script)],
        cwd=tmp_path,
        env=test_environment,
        capture_output=True,
        text=True,
        timeout=60
    )

    assert result.returncode == 0, (
        result.stdout + result.stderr
    )

    json_report = tmp_path / "linux_security_report.json"

    markdown_report = (
        tmp_path / "linux_security_report.md"
    )

    return json_report, markdown_report



def test_application_generates_both_reports(
    generated_reports
):
    json_report, markdown_report = generated_reports

    assert json_report.is_file()
    assert markdown_report.is_file()

    assert json_report.stat().st_size > 0
    assert markdown_report.stat().st_size > 0


def test_application_report_permissions(
    generated_reports
):
    json_report, markdown_report = generated_reports

    assert stat.S_IMODE(
        json_report.stat().st_mode
    ) == 0o600

    assert stat.S_IMODE(
        markdown_report.stat().st_mode
    ) == 0o600


def test_application_report_consistency(
    generated_reports
):
    json_report, markdown_report = generated_reports

    report = json.loads(
        json_report.read_text(encoding="utf-8")
    )

    markdown = markdown_report.read_text(
        encoding="utf-8"
    )

    assert report["operating_system"] == "Linux"

    assert report["total_findings"] == len(
        report["findings"]
    )

    assert len(report["modules"]) == 4

    assert report["audit_status"] in {
        "COMPLETED",
        "PARTIAL"
    }

    assert (
        f"Audit Status: {report['audit_status']}"
        in markdown
    )

    assert (
        f"Total Findings: {report['total_findings']}"
        in markdown
    )

    assert (
        f"Risk Score: {report['risk_score']}"
        in markdown
    )

    assert (
        f"Risk Level: {report['risk_level']}"
        in markdown
    )

    if report["audit_status"] == "PARTIAL":
        assert report["risk_level"] == "UNKNOWN"

        assert (
            "WARNING: The audit is incomplete"
            in markdown
        )
