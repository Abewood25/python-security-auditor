
import subprocess
import re


FAILED_AUTH_PATTERN = re.compile(
    r"failed password|authentication failure|invalid user",
    re.IGNORECASE
)

FAILED_AUTH_THRESHOLD = 5


def get_authentication_logs():
    result = subprocess.run(
        [
            "journalctl",
            "--since", "24 hours ago",
            "--no-pager"
        ],
        capture_output=True,
        text=True,
        check=True
    )

    return result.stdout.splitlines()


def audit_authentication_logs(logs):
    findings = []

    failed_attempts = [
        line for line in logs
        if FAILED_AUTH_PATTERN.search(line)
    ]

    count = len(failed_attempts)

    if count >= FAILED_AUTH_THRESHOLD:
        findings.append({
            "check": "Repeated authentication failures",
            "severity": "HIGH",
            "failed_events": count,
            "recommendation": (
                "Investigate potential brute-force activity "
                "and review authentication logs."
            )
        })

    elif count > 0:
        findings.append({
            "check": "Failed authentication detected",
            "severity": "LOW",
            "failed_events": count,
            "recommendation": (
                "Review failed authentication events."
            )
        })

    return findings


if __name__ == "__main__":
    print("Linux Authentication Security Auditor")
    print("=" * 40)

    logs = get_authentication_logs()
    findings = audit_authentication_logs(logs)

    print("\nAuthentication Security Assessment:")
    print("Review period: Last 24 hours")

    if findings:
        for finding in findings:
            print("\nSecurity Finding Detected")

            for key, value in finding.items():
                print(f"{key}: {value}")
    else:
        print("No matching authentication failures detected.")

    print(f"\nTotal findings: {len(findings)}")
