
from secure_file_writer import secure_write_text
import json
from pathlib import Path
from datetime import datetime, timezone

from linux_security import audit_file_permissions
from linux_accounts import audit_root_accounts, get_sudo_users
from linux_network import get_listening_ports, audit_network_ports
from linux_auth import get_authentication_logs, audit_authentication_logs
from linux_report_generator import save_markdown_report


SEVERITY_WEIGHTS = {
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 1
}


def calculate_risk_score(findings):
    return sum(
        SEVERITY_WEIGHTS.get(finding["severity"], 0)
        for finding in findings
    )


def determine_risk_level(score):
    if score >= 30:
        return "CRITICAL"
    elif score >= 20:
        return "HIGH"
    elif score >= 10:
        return "MEDIUM"
    else:
        return "LOW"


def run_full_linux_audit():
    findings = []
    module_results = {}

    scan_directory = Path.home() / "linux-security-lab"

    modules = {
        "File Permissions": lambda: audit_file_permissions(
            scan_directory
        ),
        "Privileged Accounts": audit_root_accounts,
        "Network Ports": lambda: audit_network_ports(
            get_listening_ports()
        ),
        "Authentication Logs": lambda: audit_authentication_logs(
            get_authentication_logs()
        )
    }

    for module_name, audit_function in modules.items():
        try:
            results = audit_function()

            findings.extend(results)

            module_results[module_name] = {
                "status": "COMPLETED",
                "findings": len(results)
            }

        except Exception as error:
            module_results[module_name] = {
                "status": "ERROR",
                "error": str(error)
            }

    risk_score = calculate_risk_score(findings)

    audit_complete = all(
        result["status"] == "COMPLETED"
        for result in module_results.values()
    )


    report = {
        "audit_timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "operating_system": "Linux",
        "scan_directory": str(scan_directory),
        "audit_status": (
            "COMPLETED"
            if audit_complete
            else "PARTIAL"
        ),
        "modules": module_results,
        "total_findings": len(findings),
        "risk_score": risk_score,
        "risk_level": (
            determine_risk_level(risk_score)
            if audit_complete
            else "UNKNOWN"
        ),
        "findings": findings
    }

    return report



if __name__ == "__main__":
    print("Full Linux Security Auditor")
    print("=" * 50)

    report = run_full_linux_audit()

    print("\nSecurity Module Results:")

    for module, result in report["modules"].items():
        print(f"{module}: {result['status']}")

    print("\nSecurity Assessment Summary:")
    print(f"Audit Status: {report['audit_status']}")
    print(f"Total Findings: {report['total_findings']}")
    print(f"Risk Score: {report['risk_score']}")
    print(f"Risk Level: {report['risk_level']}")

    for finding in report["findings"]:
        print("\nSecurity Finding Detected")

        for key, value in finding.items():
            print(f"{key}: {value}")


    secure_write_text(
        "linux_security_report.json",
        json.dumps(report, indent=4)
    )

    save_markdown_report(
        report,
        "linux_security_report.md"
    )

    print("\nSecurity reports generated successfully.")
    print("JSON Report: linux_security_report.json")
    print("Markdown Report: linux_security_report.md")
