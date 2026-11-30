
import stat
import pytest

from unittest.mock import patch
from secure_file_writer import secure_write_text


def test_secure_file_creation(tmp_path):
    output_file = tmp_path / "report.txt"

    secure_write_text(
        output_file,
        "Security assessment report"
    )

    assert output_file.exists()

    assert output_file.read_text(
        encoding="utf-8"
    ) == "Security assessment report"


def test_secure_file_permissions(tmp_path):
    output_file = tmp_path / "report.txt"

    secure_write_text(
        output_file,
        "Sensitive security information"
    )

    permissions = stat.S_IMODE(
        output_file.stat().st_mode
    )

    assert permissions == 0o600


def test_insecure_file_replacement(tmp_path):
    output_file = tmp_path / "report.txt"

    output_file.write_text("Old report")
    output_file.chmod(0o644)

    secure_write_text(
        output_file,
        "New protected report"
    )

    permissions = stat.S_IMODE(
        output_file.stat().st_mode
    )

    assert permissions == 0o600
    assert output_file.read_text() == (
        "New protected report"
    )


def test_failed_write_cleanup(tmp_path):
    output_file = tmp_path / "report.txt"

    output_file.write_text("Original report")
    output_file.chmod(0o600)

    with patch(
        "secure_file_writer.os.replace",
        side_effect=OSError("Simulated write failure")
    ):
        with pytest.raises(OSError):
            secure_write_text(
                output_file,
                "New report"
            )

    assert output_file.read_text() == "Original report"

    assert list(tmp_path.iterdir()) == [output_file]
