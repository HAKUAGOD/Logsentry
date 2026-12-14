#!/usr/bin/python3 -I
"""Fixed entry point installed at all ten paths. Daemons keep systemd's socket FDs."""
import fcntl
import os
from pathlib import Path
import sys
import time

root = Path("/opt/logsentry")
name = Path(sys.argv[0]).name
if name == "logsentryctl" and sys.argv[1:] == ["update-status"]:
    name, sys.argv[1] = "update-node.py", "status"
group = "admin" if name in ("telegram-admin.sh", "uninstall.sh", "update-node.py") else "bin"
gate = root / "maintenance"
if name in ("logsentry-approvald", "logsentry-control-broker", "logsentry-control-agent", "logsentry-gatewayd"):
    while gate.exists() and not Path("/run/logsentry-update-trial").exists():
        time.sleep(1)
elif name != "update-node.py":
    lock = os.open(root / "exec.lock", os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("LogSentry is in maintenance")
    if gate.exists():
        sys.exit("LogSentry is in maintenance")
    os.set_inheritable(lock, True)
target = (root / "current").resolve(strict=True) / group / name
os.execv(target, [str(target), *sys.argv[1:]])
