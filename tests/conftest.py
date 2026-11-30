
import sys


collect_ignore_glob = []

if sys.platform != "linux":
    collect_ignore_glob.extend([
        "test_linux_*.py",
        "test_full_linux_audit.py",
        "test_secure_file_writer.py"
    ])
