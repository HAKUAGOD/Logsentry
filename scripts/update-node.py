#!/usr/bin/python3 -I
"""Fixed-origin, code-only update. No configuration or state is installed."""
import io
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

ADMIN = Path("/opt/logsentry/admin")
BIN = Path("/usr/bin")
STATE = Path("/usr/share/logsentry/update-state")
REPO = "HAKUAGOD/Logsentry"
PROGRAMS = ("logsentry", "logsentry-control", "logsentry-approvald", "logsentry-gatewayd",
            "logsentry-control-agent", "logsentry-control-broker")


def download(url, limit, timeout=12):
    request = urllib.request.Request(url, headers={"User-Agent": "LogSentry-update"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if response.url != url:
            raise ValueError("unexpected redirect")
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("download too large")
    return data


def latest():
    url = f"https://api.github.com/repos/{REPO}/git/ref/heads/main"
    try:
        data = json.loads(download(url, 16384, timeout=6))
        if data.get("ref") != "refs/heads/main":
            raise ValueError("unexpected branch")
        commit = data["object"]["sha"]
    except (OSError, http.client.HTTPException):
        # The fixed branch archive remains available when the REST API is rate limited.
        blob = download(f"https://codeload.github.com/{REPO}/tar.gz/refs/heads/main", 8 << 20, timeout=8)
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
            commit = archive.pax_headers.get("comment", "")
    if not re.fullmatch("[a-f0-9]{40}", commit):
        raise ValueError("invalid commit")
    return commit


def build(commit):
    if commit != latest():
        raise ValueError("main changed, request a new update")
    blob = download(f"https://codeload.github.com/{REPO}/tar.gz/{commit}", 8 << 20)
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        if archive.pax_headers.get("comment") != commit:
            raise ValueError("archive revision mismatch")
        remaining = 32 << 20
        for member in archive:
            if member.isdir():
                continue
            remaining -= member.size
            prefix, _, path = member.name.partition("/")
            if (prefix != "Logsentry-" + commit or not member.isfile() or not path or
                    path.startswith("/") or ".." in Path(path).parts or remaining < 0):
                raise ValueError("unsafe source archive")
            dest = Path("src", path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as output:
                shutil.copyfileobj(archive.extractfile(member), output)
    subprocess.run(["cmake", "-S", "src", "-B", "out", "-DCMAKE_BUILD_TYPE=Release",
                    "-DCMAKE_CXX_FLAGS_RELEASE=-O2 -DNDEBUG", "-DLOGSENTRY_BUILD_ID=" + commit], check=True)
    subprocess.run(["cmake", "--build", "out", "-j2"], check=True)
    subprocess.run(["ctest", "--test-dir", "out", "--output-on-failure"], check=True)


def report(task, state):
    temp = STATE.with_suffix(".tmp")
    temp.write_text(task + " " + state)
    temp.chmod(0o644)
    temp.replace(STATE)


def active(unit):
    return subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0


def replace(source, target):
    output = tempfile.NamedTemporaryFile(dir=target.parent, delete=False)
    tmp = Path(output.name)
    try:
        with output as dst, source.open("rb") as src:
            shutil.copyfileobj(src, dst)
        tmp.chmod(0o755)
        tmp.replace(target)
    finally:
        tmp.unlink(missing_ok=True)


def install(work):
    files = {BIN / name: work / "out" / name for name in PROGRAMS}
    for name in ("logsentryctl", "telegram-admin.sh", "uninstall.sh", "update-node.py"):
        target = (BIN if name == "logsentryctl" else ADMIN) / name
        files[target] = work / "src/scripts" / name
    for target, source in files.items():
        if source.is_symlink() or not source.is_file() or target.is_symlink() or not target.is_file():
            raise ValueError("missing update component")
    binary = work / "out/logsentry"
    subprocess.run([binary, "validate-config", "/etc/logsentry/config.yaml"], check=True)
    for _ in range(60):
        if not any(active(unit) for unit in ("logsentry.service", "logsentry-notify.service",
                                             "logsentry-job-*.service", "logsentry-audit-*.service")):
            break
        time.sleep(5)
    else:
        raise RuntimeError("audit still active")
    services = [s for s in ("logsentry-approvald", "logsentry-gatewayd",
                             "logsentry-control-broker", "logsentry-control-agent") if active(s)]
    with tempfile.TemporaryDirectory(dir=ADMIN) as backup:
        for target in files:
            shutil.copy2(target, Path(backup, target.name))
        try:
            for target, source in files.items():
                replace(source, target)
            subprocess.run(["systemctl", "restart", *services], check=True)
            time.sleep(6)
            if not all(active(unit) for unit in services):
                raise RuntimeError("service failed to start")
        except BaseException:
            for target in files:
                replace(Path(backup, target.name), target)
            subprocess.run(["systemctl", "restart", *services], check=True)
            raise


def apply(commit, task):
    report(task, "building")
    account = "lsbuild-" + str(os.getpid())
    try:
        with tempfile.TemporaryDirectory(dir="/var/tmp") as directory:
            subprocess.run(["useradd", "--system", "-U", "-M", "-s", "/usr/sbin/nologin", account], check=True)
            try:
                shutil.chown(directory, account, account)
                subprocess.run(["runuser", "-u", account, "--", "/usr/bin/python3", "-I",
                                __file__, "build", commit], cwd=directory, check=True, timeout=2700)
            finally:
                subprocess.run(["userdel", account], check=True)
            install(Path(directory))
    except BaseException:
        report(task, "failed")
        raise
    report(task, "done")


if __name__ == "__main__":
    if sys.argv[1:] == ["latest"]:
        print(latest())
    elif len(sys.argv) == 3 and sys.argv[1] == "build" and os.geteuid() != 0:
        build(sys.argv[2])
    elif (len(sys.argv) == 4 and sys.argv[1] == "apply" and os.geteuid() == 0 and
          re.fullmatch("[a-f0-9]{40}", sys.argv[2]) and re.fullmatch("[a-f0-9]{32}", sys.argv[3])):
        apply(sys.argv[2], sys.argv[3])
    else:
        sys.exit(2)
