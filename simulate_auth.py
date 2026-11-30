
from linux_auth import audit_authentication_logs


scenarios = {
    "Scenario 1: Normal activity": [
        "Accepted password for testuser",
        "Session opened for testuser"
    ],

    "Scenario 2: Isolated authentication failure": [
        "Failed password for testuser"
    ],

    "Scenario 3: Potential brute-force activity": [
        "Failed password for testuser from 192.0.2.10"
        for _ in range(6)
    ]
}


for scenario, logs in scenarios.items():
    print("\n" + "=" * 50)
    print(scenario)
    print("=" * 50)

    findings = audit_authentication_logs(logs)

    if findings:
        for finding in findings:
            for key, value in finding.items():
                print(f"{key}: {value}")
    else:
        print("No security findings detected.")

    print(f"\nTotal findings: {len(findings)}")
