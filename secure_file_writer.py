
import os
import tempfile
from pathlib import Path


def secure_write_text(output_path, content):
    output_path = Path(output_path)
    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output_path.parent,
            delete=False
        ) as temporary_file:

            temporary_path = Path(
                temporary_file.name
            )

            os.fchmod(
                temporary_file.fileno(),
                0o600
            )

            temporary_file.write(content)

        os.replace(
            temporary_path,
            output_path
        )

    finally:
        if temporary_path is not None:
            temporary_path.unlink(
                missing_ok=True
            )
