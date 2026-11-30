
from unittest.mock import patch
from types import SimpleNamespace

from linux_network import (
    audit_network_ports,
    get_listening_ports
)


def test_approved_network_ports():
    ports = [
        {
            "protocol": "tcp",
            "address": "127.0.0.1",
            "port": 53
        },
        {
            "protocol": "udp",
            "address": "127.0.0.1",
            "port": 323
        }
    ]

    findings = audit_network_ports(ports)

    assert len(findings) == 0


def test_unexpected_network_port():
    ports = [
        {
            "protocol": "tcp",
            "address": "127.0.0.1",
            "port": 8080
        }
    ]

    findings = audit_network_ports(ports)

    assert len(findings) == 1
    assert findings[0]["severity"] == "MEDIUM"
    assert findings[0]["port"] == 8080
    assert findings[0]["check"] == "Unexpected listening port"


def test_multiple_unexpected_ports():
    ports = [
        {
            "protocol": "tcp",
            "address": "127.0.0.1",
            "port": 8080
        },
        {
            "protocol": "tcp",
            "address": "127.0.0.1",
            "port": 4444
        },
        {
            "protocol": "udp",
            "address": "127.0.0.1",
            "port": 53
        }
    ]

    findings = audit_network_ports(ports)

    assert len(findings) == 2

    assert all(
        finding["severity"] == "MEDIUM"
        for finding in findings
    )

    assert {finding["port"] for finding in findings} == {
        8080, 4444
    }


def test_listening_port_collection():
    simulated_output = (
        "tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*\n"
        "udp UNCONN 0 0 127.0.0.1:53 0.0.0.0:*\n"
    )

    mock_result = SimpleNamespace(
        stdout=simulated_output,
        returncode=0
    )

    with patch(
        "linux_network.subprocess.run",
        return_value=mock_result
    ):
        ports = get_listening_ports()

    assert len(ports) == 2
    assert ports[0]["port"] == 8080
    assert ports[0]["protocol"] == "tcp"
    assert ports[1]["port"] == 53
    assert ports[1]["protocol"] == "udp"
