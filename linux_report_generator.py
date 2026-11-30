from secure_file_writer import secure_write_text
import json
from pathlib import Path



def generate_markdown_report(report):
    lines = [
        "# Linux Security Assessment Report",
        "",
        "## Executive Summary",
        "",
        f"- Audit Timestamp: {report['audit_timestamp']}",
        f"- Operating System: {report['operating_system']}",
        f"- Audit Status: {report['audit_status']}",
        f"- Total Findings: {report['total_findings']}",
        (
        f"- Risk Score: {report['risk_score']}"
    + (
        " (completed checks only)"
        if report["audit_status"] != "COMPLETED"
        else ""
    )
    ),
        f"- Risk Level: {report['risk_level']}",
        "",
        "## Security Module Results",
        "",
        "| Security Module | Status | Findings |",
        "|---|---|---|"
    ]

    for module, result in report["modules"].items():
        status = result["status"]
        count = result.get("findings", "N/A")

        lines.append(
            f"| {module} | {status} | {count} |"
        )

    lines.extend([
        "",
        "## Security Findings",
        ""
    ])

    if report["findings"]:
        for number, finding in enumerate(
            report["findings"], start=1
        ):
            lines.append(
                f"### Finding {number}: {finding['check']}"
            )

            for key, value in finding.items():
                if key != "check":
                    label = key.replace("_", " ").title()
                    lines.append(f"- {label}: {value}")

            lines.append("")

    else:
        lines.append(
            "No security findings detected within "
            "the completed checks."
        )

    lines.extend([
        "",
        "## Recommendations",
        "",
        "- Maintain secure file permissions.",
        "- Regularly review privileged accounts.",
        "- Monitor unexpected listening network ports.",
        "- Investigate repeated authentication failures.",
        "- Review security logs regularly.",
        "",
        "## Scope and Limitations",
        "",
        f"- File scan scope: {report['scan_directory']}",
        "- Authentication review period: Last 24 hours.",
        "- Network checks use a training port allowlist.",
        "- Privileged account checks detect unexpected UID 0 accounts.",
        "- Journal visibility depends on account permissions.",
        "- Risk scores use a custom training policy.",
        "- This assessment does not guarantee system security."
    ])

    if report["audit_status"] != "COMPLETED":
        lines.extend([
            "",
            "**WARNING: The audit is incomplete. "
            "Review failed modules before interpreting results.**"
        ])

    return "\n".join(lines) + "\n"


def save_markdown_report(report, output_path):
    content = generate_markdown_report(report)

    secure_write_text(output_path, content)


if __name__ == "__main__":
    with open(
        "linux_security_report.json",
        encoding="utf-8"
    ) as file:
        report = json.load(file)

    save_markdown_report(
        report,
        "linux_security_report.md"
    )

    print("Markdown security report generated successfully.")
    print("Report saved: linux_security_report.md")
