
import subprocess


APPROVED_PORTS = {53, 323}


def get_listening_ports():
    result = subprocess.run(
        ["ss", "-H", "-tuln"],
        capture_output=True,
        text=True,
        check=True
    )

    ports = []

    for line in result.stdout.splitlines():
        fields = line.split()

        if len(fields) < 5:
            continue

        protocol = fields[0]
        local_address = fields[4]

        address, separator, port = local_address.rpartition(":")

        if separator and port.isdigit():
            ports.append({
                "protocol": protocol,
                "address": address,
                "port": int(port)
            })

    return ports


def audit_network_ports(ports):
    findings = []

    for service in ports:
        if service["port"] not in APPROVED_PORTS:
            findings.append({
                "check": "Unexpected listening port",
                "severity": "MEDIUM",
                "protocol": service["protocol"],
                "address": service["address"],
                "port": service["port"],
                "recommendation": (
                    "Investigate the listening service "
                    "and verify authorization."
                )
            })

    return findings


if __name__ == "__main__":
    print("Linux Network Security Auditor")
    print("=" * 40)

    ports = get_listening_ports()

    print("\nListening Network Ports:")

    for service in ports:
        print(
            f"{service['protocol'].upper()} | "
            f"{service['address']} | "
            f"Port {service['port']}"
        )

    findings = audit_network_ports(ports)

    print("\nNetwork Security Assessment:")

    if findings:
        for finding in findings:
            print("\nSecurity Finding Detected")

            for key, value in finding.items():
                print(f"{key}: {value}")
    else:
        print("No unexpected listening ports detected.")

    print(f"\nTotal findings: {len(findings)}")
