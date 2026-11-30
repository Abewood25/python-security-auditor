import pytest
from linux_security import audit_file_permissions



def test_secure_file_permissions(tmp_path):
    secure_file = tmp_path / "secure.txt"
    secure_file.write_text("Secure configuration")
    secure_file.chmod(0o600)

    findings = audit_file_permissions(tmp_path)

    assert len(findings) == 0


def test_world_writable_file(tmp_path):
    insecure_file = tmp_path / "insecure.txt"
    insecure_file.write_text("Insecure configuration")
    insecure_file.chmod(0o666)

    findings = audit_file_permissions(tmp_path)

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["check"] == "World-writable file"
    assert findings[0]["permissions"] == "0o666"


def test_multiple_insecure_files(tmp_path):
    for number in range(3):
        insecure_file = tmp_path / f"config_{number}.txt"
        insecure_file.write_text("Test configuration")
        insecure_file.chmod(0o666)

    findings = audit_file_permissions(tmp_path)

    assert len(findings) == 3
    assert all(
        finding["severity"] == "HIGH"
        for finding in findings
    )


def test_remediated_file_permissions(tmp_path):
    test_file = tmp_path / "configuration.txt"
    test_file.write_text("Test configuration")
    test_file.chmod(0o666)

    initial_findings = audit_file_permissions(tmp_path)

    assert len(initial_findings) == 1

    test_file.chmod(0o600)

    final_findings = audit_file_permissions(tmp_path)

    assert len(final_findings) == 0


def test_missing_scan_directory(tmp_path):
    missing_directory = tmp_path / "missing_directory"

    with pytest.raises(
        FileNotFoundError,
        match="Scan directory does not exist"
    ):
        audit_file_permissions(missing_directory)


def test_invalid_scan_directory(tmp_path):
    invalid_directory = tmp_path / "regular_file.txt"

    invalid_directory.write_text(
        "This is a file, not a directory."
    )

    with pytest.raises(
        NotADirectoryError,
        match="Invalid scan directory"
    ):
        audit_file_permissions(invalid_directory)


def test_empty_scan_directory(tmp_path):
    empty_directory = tmp_path / "empty_directory"

    empty_directory.mkdir()

    findings = audit_file_permissions(
        empty_directory
    )

    assert findings == []
