#!/usr/bin/python3 -I
"""Offline upgrade/rollback drill for disposable systemd image runners only."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"scripts"))
import bundle as b
from bundle import require
import switch as s


def provision(db, os_id):
    require("systemd.unit=logsentry-drill.service" in Path("/proc/cmdline").read_text().split())
    require(not s.CURRENT.exists() and not s.GATE.exists())
    identity = b.decode(s.run("logsentry", "--build-identity"))
    require(identity["sha"] == "local" and identity["recipe"] == identity["build_seq"] == 0)
    snapshot = s.units()
    s.manage("stop", snapshot)
    originals = s.original_files()
    files = [dict(path=path, bytes=f["bytes"], sha256=f["sha256"], mode="0755") for path, f in originals.items()]
    entry = dict(identity, platform=os_id, state_rw=[1], data_epoch=1,
                 package_sha256=b.digest(Path("bridge.tar.gz").read_bytes()),
                 manifest_sha256=b.digest(json.dumps(files).encode()))
    state = {"current": entry, "high": entry, "files": files}
    for name in originals:
        dest = s.slot(state) / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        s.replace(dest, s.fixed(name).read_bytes(), 0o755)
    s.check_slot(state)
    s.switch_to(s.slot(state))
    s.migrate_entries({"original": originals})
    with db:
        s.save(db, "installed", state)
    s.manage("start", snapshot)
    return state


def test(job, dest, os_id, tier):
    require(os.geteuid() == 0 and Path("/run/logsentry-release-test").read_text().strip() == os_id+":"+tier)
    require(s.platform() == os_id and tier in ("minimum", "patched") and
            not any(shutil.which(program) for program in ("gcc", "g++", "cmake")))
    report = (dest/(os_id+".json")).read_bytes()
    pkg = b.decode(report)
    identity = pkg.pop("identity")
    require(pkg.pop("platform") == os_id and all(identity[k] == job[k] for k in ("sha", "build_seq", "recipe")))
    require(pkg["asset"] == f"logsentry-{b.build_id(job)}-{os_id}.tar.gz" and b.hex_id(pkg["sha256"]))
    blob = (dest/pkg["asset"]).read_bytes()
    require(b.digest(blob) == pkg["sha256"])
    b.validate_package(job, os_id, dict(pkg, evidence_sha256=b.digest(report)))
    s.BASE = Path("/usr/libexec/logsentry-update")
    db = s.database()
    require(s.get(db, "pending") is None and not s.GATE.exists())
    original = s.get(db, "installed") or provision(db, os_id)
    s.check_slot(original)
    before = b.digest(s.CONFIG.read_bytes())
    entry = dict(identity, platform=os_id, package_sha256=pkg["sha256"], manifest_sha256=b.digest(report),
                 state_rw=[1], data_epoch=1)
    state = {"current": entry, "high": entry, "files": pkg["files"]}
    snapshot = s.units()
    require("logsentry-control-broker.service" in snapshot)
    s.dependencies(pkg)
    s.replace(s.CACHE/pkg["sha256"], blob, 0o600)
    s.stage(dict(identity, platforms={os_id: pkg}), state)
    require(s.preflight(state) == s.preflight(original))
    tx = {"id": os.urandom(16).hex(), "units": snapshot, "new": state, "checked": time.time(), "disabled": []}
    s.checkpoint(db, tx, "draining")
    try:
        s.replace(s.GATE, b"test")
        with (s.OPT/"exec.lock").open("rb") as lock:
            s.drain(snapshot, lock)
            s.checkpoint(db, tx, "prepared")
            s.manage("stop", snapshot)
            s.switch_to(s.slot(state))
            s.restart(snapshot, s.slot(state))
            require(s.healthy(snapshot, s.slot(state)))
    finally:
        s.recover(db)
    require(s.CURRENT.resolve() == s.slot(original) and s.units() == snapshot)
    require(b.digest(s.CONFIG.read_bytes()) == before and s.healthy(snapshot, s.slot(original)))
    require(b.decode(s.run("logsentry", "--build-identity")) == {k: original["current"][k] for k in b.IDENTITY})
    return {"job": job, "platform": os_id, "tier": tier, "sha256": pkg["sha256"],
            "passed": ["load", "config", "control", "upgrade", "rollback"]}


if __name__ == "__main__":
    with (s.DATA / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print(json.dumps(test(b.decode(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4])))
