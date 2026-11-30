
from pathlib import Path
import stat



def audit_file_permissions(directory):
    findings = []

    scan_path = Path(directory)

    if not scan_path.exists():
        raise FileNotFoundError(
            f"Scan directory does not exist: {scan_path}"
        )

    if not scan_path.is_dir():
        raise NotADirectoryError(
            f"Invalid scan directory: {scan_path}"
        )

    for file_path in scan_path.rglob("*"):

        if file_path.is_symlink():
            continue

        if file_path.is_file():

            permissions = file_path.stat().st_mode

            if permissions & stat.S_IWOTH:

                findings.append({
                    "check": "World-writable file",
                    "severity": "HIGH",
                    "file": str(file_path),
                    "permissions": oct(
                        stat.S_IMODE(permissions)
                    ),
                    "recommendation": (
                        "Remove unnecessary write permissions "
                        "for other users."
                    )
                })

    return findings



if __name__ == "__main__":
    scan_directory = Path.home() / "linux-security-lab"

    print("Linux Security Auditor")
    print("=" * 40)
    print(f"Scanning: {scan_directory}")

    findings = audit_file_permissions(scan_directory)

    if findings:
        for finding in findings:
            print("\nSecurity Finding Detected")
            for key, value in finding.items():
                print(f"{key}: {value}")
    else:
        print("\nNo world-writable files detected.")

    print(f"\nTotal findings: {len(findings)}")
