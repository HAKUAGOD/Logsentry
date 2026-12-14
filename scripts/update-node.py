#!/usr/bin/python3 -I
"""Compatibility entry point. Updates are accepted only by the local broker."""
from pathlib import Path
import sys

if __name__ == "__main__":
    if sys.argv[1:] != ["status"]:
        sys.exit(2)
    path = Path("/usr/share/logsentry/update-state")
    print(path.read_text().strip() if path.is_file() else "not enrolled")
