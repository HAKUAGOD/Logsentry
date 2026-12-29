#!/usr/bin/python3 -I
"""Exercise the real installers, approvald, broker, update unit and rollback on disposable VMs."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tarfile
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bundle as b
from bundle import require
import switch as s
sys.path.insert(0, str(ROOT / "packaging"))
import kit

MIRROR = Path("/run/logsentry-drill")
NODE = "managed-node-01"
ETC = Path("/etc/logsentry")
KEYS = ETC / "keys"


def execute(*args, **kwargs):
    return subprocess.run(args, check=True, stdout=sys.stderr, timeout=900, **kwargs)


def clean_host():
    require(not any(shutil.which(cmd) for cmd in ("gcc", "g++", "cc", "cmake", "make", "go", "git")),
            "compiler or build tooling present")


def identity():
    return b.decode(s.run("logsentry", "--build-identity"))


def fixture(old, new, packages, work, os_id):
    MIRROR.mkdir(mode=0o755, exist_ok=True)
    for name, raw in (("old.json", old), ("new.json", new)):
        release = b.decode(raw)
        b.validate(release)
        pkg = release["platforms"][os_id]
        data = (packages/pkg["asset"]).read_bytes()
        require(b.digest(data) == pkg["sha256"])
        (MIRROR/pkg["asset"]).write_bytes(data)
        (MIRROR/name).write_bytes(raw)
    # One-time test-only node signing identity. Private material stays inside this VM.
    der = s.run("openssl", "genpkey", "-algorithm", "ED25519", "-outform", "DER")
    pub = s.run("openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER", input=der)[-32:]
    (MIRROR/"node.pub").write_text(pub.hex())
    (MIRROR/"server").write_text(NODE)
    execute(work/"drill", "-test.run", "^TestCreateDrill$", env=dict(os.environ, LOGSENTRY_VM_DRILL="1"))
    for p in MIRROR.iterdir():
        if p.name != "permit.json" and p.is_file():
            p.chmod(0o644)
    return der[-32:], pub


def request(sock, message):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(30)
        client.connect("/run/logsentry-control/" + sock + ".sock")
        client.sendall(json.dumps(message).encode() + b"\n")
        return b.decode(client.makefile("rb").readline())


def prepare_node(secret, pub):
    s.replace(KEYS/"node.key", secret.hex().encode(), 0o400)
    s.replace(KEYS/"node.pub", pub.hex().encode())
    execute("logsentry-control", "keygen", KEYS/"approval-test.key", KEYS/"controller.pub")
    execute("openssl", "req", "-x509", "-newkey", "ed25519", "-nodes", "-subj", "/CN=drill",
            "-keyout", ETC/"tls/node.key", "-out", ETC/"tls/node.crt", "-days", "1")
    s.replace(KEYS/"admin.totp", base64.b32encode(os.urandom(20)), 0o400)
    for name in ("admin.totp", "approval-test.key"):
        shutil.chown(KEYS/name, user="logsentry-approval")
        (KEYS/name).chmod(0o400)
    (KEYS/"controller.pub").chmod(0o644)
    data = s.CONFIG.read_text().replace("/keys/controller.key", "/keys/approval-test.key")
    s.CONFIG.write_text(data)
    execute("systemctl", "start", "logsentry-control-broker.socket", "logsentry-control-broker.service",
            "logsentry-approvald.service")


def totp():
    count = int(time.time()) // 30
    key = base64.b32decode((KEYS/"admin.totp").read_bytes())
    mac = hmac.digest(key, count.to_bytes(8, "big"), "sha1")
    off = mac[-1] & 15
    return f"{(int.from_bytes(mac[off:off+4], 'big') & 0x7fffffff) % 1000000:06}"


def authorized(selector, pub):
    der = s.run("openssl", "x509", "-in", ETC/"tls/node.crt", "-outform", "DER")
    status = b.decode(s.STATUS.read_bytes())
    node = {"server_id": NODE, "node_key_id": b.digest(pub)[:16], "fingerprint": b.digest(der),
            "bundle1": status["bundle1"]}
    plan = b.decode(s.run(s.BASE/"switch.py", "preview", selector, json.dumps([node]), timeout=45))
    args = plan["nodes"][0]["args"]
    stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
    now = int(time.time())
    args.update(window_start=stamp(now), window_end=stamp(now+600))
    task, batch = secrets.token_hex(16), secrets.token_hex(16)
    command = dict(version=1, command_id=task, parent_id=batch, server_id=NODE, action="update_bundle",
                   args=args, requested_by="1", issued_at=stamp(now), expires_at=stamp(now+600),
                   nonce=secrets.token_hex(16), approval_level="totp", policy_revision=1, key_id="", signature="")
    approved = request("approval", dict(commands=[command], administrator="1", totp=totp(), batch_id=batch))
    require(approved.get("batch_id") == batch, "approval failed")
    signed = approved["commands"][0]
    result = request("broker", signed)
    require(result.get("status") == "accepted", "broker did not accept approved task")
    require(request("broker", {"bundle_ack": signed}).get("ok"), "broker did not record acknowledgement")
    until = time.monotonic()+500
    while time.monotonic() < until:
        status = b.decode(s.STATUS.read_bytes())
        if status.get("update_task") == task and status["update_phase"] in ("done", "failed"):
            require(status["update_phase"] == "done", "update failed " + str(status.get("update_error")))
            receipt = status["receipt"]
            require(receipt["command_id"] == task and receipt["code"] == "bundle_committed"
                    and receipt["data"]["target"] == args["target"] and len(receipt["signature"]) == 128)
            return task
        time.sleep(1)
    raise TimeoutError("update completion timeout")


def quick(archive, selector):
    root = MIRROR/"root.json"
    execute("sh", ROOT/"scripts/quick-install.sh", archive, b.digest(archive.read_bytes()),
            root, b.digest(root.read_bytes()), selector)
    execute("logsentryctl", "validate")
    clean_host()


def phase(message):
    print(message, file=sys.stderr, flush=True)


def test(work, os_id, tier):
    work = work.resolve()
    require(os.geteuid() == 0 and Path("/run/logsentry-release-test").read_text().strip() == os_id+":"+tier)
    require("systemd.unit=logsentry-drill.target" in Path("/proc/cmdline").read_text().split() or
            (tier == "local" and socket.gethostname() == "z4drill"))
    require(not ETC.exists() and not s.OPT.exists() and not s.DATA.exists() and not shutil.which("logsentry"))
    require(os_id == s.platform())
    clean_host()
    s.BASE = Path("/usr/libexec/logsentry-update")
    old_raw = (work/"old.json").read_bytes()
    raw = (work/"new.json").read_bytes()
    old, new = b.decode(old_raw), b.decode(raw)
    # Compare the distributable kit byte for byte before substituting the
    # VM-only test transport. Never put the drill binary in an upload directory.
    bootstrap = work/f"bootstrap-{b.build_id(new)}-{os_id}.tar.gz"
    broker = work/"logsentry-control-broker"
    with tarfile.open(bootstrap, "r:gz") as tar:
        member = tar.getmember("build/logsentry-control-broker")
        require(member.isreg() and member.size <= 64 << 20)
        broker.write_bytes(tar.extractfile(member).read())
    broker.chmod(0o755)
    rebuilt = work/"recheck"/bootstrap.name
    rebuilt.parent.mkdir(exist_ok=True)
    kit.build(rebuilt, os_id, work/"ls-switch", broker)
    # gzip headers can differ across Python/zlib versions.
    with tarfile.open(bootstrap) as published, tarfile.open(rebuilt) as check:
        def inventory(archive):
            return [(f.name, f.mode, b.digest(archive.extractfile(f).read())) for f in archive if f.isreg()]
        require(all(f.isreg() for f in published) and inventory(published) == inventory(check))
    require(b.decode(s.run(broker, "--build-identity")) == {k: new[k] for k in b.IDENTITY})
    failed = subprocess.run([work/"ls-switch", "catalog", "stable"], stdout=subprocess.DEVNULL)
    require(failed.returncode != 0, "production verifier accepted absent root")
    secret, pub = fixture(old_raw, raw, work, work, os_id)
    archive = work/"drill.tgz"
    kit.build(archive, os_id, work/"drill", work/"logsentry-control-broker")
    expected = {k: new[k] for k in b.IDENTITY}
    prior = {k: old[k] for k in b.IDENTITY}
    require(expected != prior)
    phase("fresh signed bootstrap")
    quick(archive, "stable")
    require(identity() == expected)
    execute("systemctl", "start", "logsentry-prefetch.service")
    cached = s.CACHE / new["platforms"][os_id]["sha256"]
    require(b.digest(cached.read_bytes()) == cached.name)
    cached.write_bytes(b"truncated")
    execute("systemctl", "start", "logsentry-prefetch.service")
    require(b.digest(cached.read_bytes()) == cached.name, "corrupt cache was not replaced")
    initial = b.digest(s.CONFIG.read_bytes())
    key = b.digest((ETC/"redaction.key").read_bytes())
    phase("preserving reinstall")
    execute("sh", ROOT/"scripts/uninstall.sh")
    for timer in ("logsentry.timer", "logsentry-notify.timer"):
        state = s.run("systemctl", "show", "-p", "ActiveState", "--value", timer)
        require(state.strip() == b"inactive", f"{timer} was not stopped by uninstall")
    quick(archive, "stable")
    require(identity() == expected and b.digest(s.CONFIG.read_bytes()) == initial
            and b.digest((ETC/"redaction.key").read_bytes()) == key)
    # Only the installation created above in a guarded empty VM can reach this cleanup.
    execute("sh", ROOT/"scripts/uninstall.sh", "--purge", "--yes")
    execute("sh", ROOT/"scripts/verify-uninstalled.sh", "--purged")
    phase("historical install " + b.build_id(old))
    prior_root = work/"original"
    prior_root.mkdir()
    pkg = old["platforms"][os_id]
    with (work/pkg["asset"]).open("rb") as stream:
        b.unpack(stream, prior_root, pkg)
    for name in b.FILES:
        (prior_root/name).chmod(0o755)
    execute("sh", work/"history/scripts/install.sh", prior_root/"bin")
    require(identity() == prior)
    for spec in pkg["files"]:
        require(b.digest(s.fixed(spec["path"]).read_bytes()) == spec["sha256"], "historical input mismatch")
    execute("systemctl", "start", "logsentry.timer")
    execute("systemctl", "disable", "--now", "logsentry-notify.timer")
    prepare_node(secret, pub)
    before = [b.digest(p.read_bytes()) for p in (s.CONFIG, KEYS/"node.key", ETC/"redaction.key")]
    phase("legacy enrollment " + b.build_id(old))
    quick(archive, b.candidate(old))
    require(identity() == prior)
    phase("signed upgrade " + b.build_id(new))
    counter = int(time.time()) // 30
    upgrade = authorized("stable", pub)
    require(identity() == expected)
    state = b.decode(s.STATUS.read_bytes())["bundle1"]
    require(state["current"] == state["high"] and state["current"]["manifest_sha256"] == b.digest(raw))
    permit_raw = (MIRROR/"permit.json").read_bytes()
    nonce = b.decode(base64.b64decode(b.decode(permit_raw)["payload"]))["nonce"]
    selector = "rollback/" + b.digest(old_raw) + "/" + nonce
    failed = subprocess.run([s.BASE/"ls-switch", "catalog", selector], stdout=subprocess.DEVNULL)
    require(failed.returncode != 0, "rollback accepted without emergency signatures")
    s.replace(s.TRUST/"permits"/(nonce+".json"), permit_raw, 0o600)
    while int(time.time()) // 30 <= counter:
        time.sleep(1)
    phase("authorized rollback " + b.build_id(old))
    rollback = authorized(selector, pub)
    require(identity() == prior)
    state = b.decode(s.STATUS.read_bytes())["bundle1"]
    require(state["current"]["manifest_sha256"] == b.digest(old_raw) and state["high"]["manifest_sha256"] == b.digest(raw))
    with sqlite3.connect(s.DATA/"state.sqlite3") as db:
        require(db.execute("SELECT count(*) FROM permits WHERE nonce=?", (nonce,)).fetchone()[0] == 1)
        require(db.execute("SELECT count(*) FROM tasks WHERE phase='done' AND id IN (?,?)",
                           (upgrade, rollback)).fetchone()[0] == 2)
    require(before == [b.digest(p.read_bytes()) for p in (s.CONFIG, KEYS/"node.key", ETC/"redaction.key")])
    require(not s.GATE.exists())
    execute("systemctl", "is-active", "logsentry.timer")
    require(s.run("systemctl", "show", "-p", "ActiveState", "--value", "logsentry-notify.timer").strip()
            == b"inactive", "inactive timer unexpectedly started")
    clean_host()
    execute("logsentryctl", "validate")
    return {"platform": os_id, "tier": tier, "sha256": new["platforms"][os_id]["sha256"],
            "bootstrap": b.digest(bootstrap.read_bytes()),
            "identity": expected, "previous": prior, "previous_manifest": b.digest(old_raw),
            "passed": ["fresh", "prefetch-repair", "reinstall", "bridge", "approval", "commit", "receipt",
                       "rollback-denied", "rollback", "high-water", "no-compiler"]}


if __name__ == "__main__":
    print(json.dumps(test(Path(sys.argv[1]), sys.argv[2], sys.argv[3])))
