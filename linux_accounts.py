
import pwd
import grp


def audit_root_accounts():
    findings = []

    for account in pwd.getpwall():
        if account.pw_uid == 0 and account.pw_name != "root":
            findings.append({
                "check": "Unexpected root-level account",
                "severity": "HIGH",
                "username": account.pw_name,
                "uid": account.pw_uid,
                "recommendation": (
                    "Investigate and verify account authorization."
                )
            })

    return findings


def get_sudo_users():
    try:
        sudo_group = grp.getgrnam("sudo")

        users = set(sudo_group.gr_mem)

        for account in pwd.getpwall():
            if account.pw_gid == sudo_group.gr_gid:
                users.add(account.pw_name)

        return sorted(users)

    except KeyError:
        return []


if __name__ == "__main__":
    print("Linux Privileged Account Auditor")
    print("=" * 40)

    print("\nSudo group members:")

    sudo_users = get_sudo_users()

    for user in sudo_users:
        print(f"- {user}")

    findings = audit_root_accounts()

    print("\nRoot Account Security Assessment:")

    if findings:
        for finding in findings:
            for key, value in finding.items():
                print(f"{key}: {value}")
    else:
        print("No unexpected UID 0 accounts detected.")

    print(f"\nTotal findings: {len(findings)}")
