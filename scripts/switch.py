#!/usr/bin/python3 -I
"""Trusted, locally provisioned orchestration. No package-provided hooks."""
import datetime
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

if sys.platform == "linux":
    import fcntl

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
import bundle as b
from bundle import require

OPT = Path("/opt/logsentry")
SLOTS = OPT / "slots"
CURRENT = OPT / "current"
GATE = OPT / "maintenance"
DATA = Path("/var/lib/logsentry-update")
STATUS = Path("/usr/share/logsentry/update-state")
CONFIG = Path("/etc/logsentry/config.yaml")
TRUST = CONFIG.parent / "update"
FETCH = "logsentry-fetch"
CACHE = Path("/var/lib/logsentry-fetch")
SERVICES = ["logsentry-control-broker.socket", "logsentry-control-broker.service", "logsentry-approvald.service",
            "logsentry-gatewayd.service", "logsentry-control-agent.service"]
SOCKETS = {"logsentry-control-broker.service": "/run/logsentry-control/broker.sock",
           "logsentry-approvald.service": "/run/logsentry-control/approval.sock"}


def run(*args, timeout=30, **kwargs):
    return subprocess.run(args, check=True, timeout=timeout, stdout=subprocess.PIPE, **kwargs).stdout


def platform():
    info = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines()
                if line.startswith(("ID=", "VERSION_ID=")))
    os_id = "-".join([info[k].strip('"') for k in ("ID", "VERSION_ID")] +
                     [run("dpkg", "--print-architecture").decode().strip()])
    require(os_id in b.PLATFORMS and os.uname().machine == "x86_64", "unsupported platform")
    return os_id


def catalog(selector):
    require(run("timedatectl", "show", "-p", "NTPSynchronized", "--value").strip() == b"yes",
            "unsynchronized clock")
    doc = b.decode(run(BASE / "ls-switch", "catalog", selector, timeout=32))
    if selector != "revocations":
        b.validate(doc["release"])
    return doc


def pinned(doc, selector, node, used=()):
    state = node["bundle1"]
    old = state["current"]
    require(selector == "stable" or selector.startswith("rollback/") or state["pilot"], "not a pilot")
    action = b.authorize(doc, selector, old, state["high"], node["server_id"], node["node_key_id"],
                         int(time.time()), used)
    target = {k: doc["release"][k] for k in b.IDENTITY}
    target.update(channel=selector, selection=doc["selection"], manifest_sha256=doc["manifest_sha256"],
                  permit_sha256=doc.get("permit_sha256", ""))
    args = {k: node[k] for k in ("fingerprint", "node_key_id")}
    args.update(target=target, platform=old["platform"],
                package_sha256=doc["release"]["platforms"][old["platform"]]["sha256"],
                source={k: old[k] for k in (*b.IDENTITY, "manifest_sha256", "package_sha256")})
    return action, args


def preview(doc, selector, nodes):
    require(1 <= len(nodes) <= 50 and (selector == "stable" or len(nodes) == 1))
    r = doc["release"]
    plan = {"summary": f"{selector} #{doc['selection']} · {r['version']} {b.build_id(r)}\n"
                       f"{r['sha']}\n清单 {doc['manifest_sha256']}", "nodes": []}
    wave, count, groups = 1, 0, set()
    for node in nodes:
        action, args = pinned(doc, selector, node)
        old = args["source"]
        label = f"{args['platform']} · {old['version']} {b.build_id(old)}"
        item = {"server_id": node["server_id"]}
        if action == "current":
            label += " · 已安装"
        else:
            tags = {s for s in node.get("tags", []) if s.startswith("group:")}
            if count == 5 or groups & tags or (count and node["server_id"] == "_gateway"):
                wave += 1
                count, groups = 0, set()
            groups.update(tags)
            count += 1
            label += f" · 第 {wave} 波 · 包 {args['package_sha256'][:16]}"
            args["wave"] = wave
            item["args"] = args
        item["label"] = label
        plan["nodes"].append(item)
    return plan


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace(path, data, mode=0o644):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.flush()
            os.fchmod(tmp.fileno(), mode)
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
            sync_dir(path.parent)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def switch_to(path):
    link = OPT / ".next"
    link.unlink(missing_ok=True)
    link.symlink_to(path)
    os.replace(link, CURRENT)
    sync_dir(OPT)


def slot(state):
    value = state["current"]["package_sha256"]
    require(b.hex_id(value))
    return SLOTS / value


def read_regular(path, size, sha, directory=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as src:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size, "not a regular file")
        data = src.read(size + 1)
        require(len(data) == size and b.digest(data) == sha, "content mismatch")
        return data


def check_slot(state):
    base = slot(state)
    require(not base.is_symlink() and {f["path"] for f in state["files"]} == set(b.FILES))
    for spec in state["files"]:
        path = base / spec["path"]
        info = path.lstat()
        require(not path.parent.is_symlink() and info.st_uid == info.st_gid == 0
                and stat.S_IMODE(info.st_mode) == 0o755, "unsafe slot permissions")
        read_regular(path, spec["bytes"], spec["sha256"])


def fetch(selector, os_id, pkg):
    data = run(BASE / "ls-switch", "fetch", selector, os_id, timeout=92)
    require(len(data) == pkg["bytes"] and b.digest(data) == pkg["sha256"], "bad download")
    replace(CACHE / pkg["sha256"], data, 0o600)


def stage(r, state):
    pkg = r["platforms"][state["current"]["platform"]]
    dest = slot(state)
    if dest.exists():
        check_slot(state)
        return
    require(shutil.disk_usage(OPT).free > pkg["expanded"] * 2 + (256 << 20)
            and shutil.disk_usage(DATA).free > pkg["bytes"] + (64 << 20), "insufficient space")
    cached = CACHE / pkg["sha256"]
    if not cached.is_file():
        run("runuser", "-u", FETCH, "--", BASE / "switch.py", "fetch", b.candidate(r), platform(),
            input=json.dumps(pkg).encode(), timeout=96)
    blob = read_regular(cached, pkg["bytes"], pkg["sha256"])
    with tempfile.TemporaryDirectory(dir=SLOTS) as tmp, tempfile.TemporaryFile(dir=DATA) as private:
        private.write(blob)
        private.flush()
        private.seek(0)
        work = Path(tmp)
        work.chmod(0o711)
        out = work / "unpack"
        out.mkdir(mode=0o700)
        shutil.chown(out, FETCH, FETCH)
        run("unshare", "--net", "--", "runuser", "-u", FETCH, "--", BASE / "switch.py", "unpack",
            out, json.dumps(pkg["files"]), stdin=private)
        ready = work / "ready"
        ready.mkdir()
        ready.chmod(0o755)
        for group in ("admin", "bin"):
            (ready / group).mkdir()
            (ready / group).chmod(0o755)
            fd = os.open(out / group, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                for spec in pkg["files"]:
                    prefix, name = spec["path"].split("/")
                    if prefix == group:
                        data = read_regular(name, spec["bytes"], spec["sha256"], fd)
                        replace(ready / group / name, data, 0o755)
            finally:
                os.close(fd)
        sync_dir(ready)
        ready.rename(dest)
        sync_dir(SLOTS)
    check_slot(state)


def dependencies(pkg):
    # dpkg-shlibdeps can emit a virtual ABI name (e.g. libre2-11-absl20240722).
    fields = ("Package", "Architecture", "db:Status-Status", "Version", "Provides")
    fmt = r"\t".join("$" + "{" + f + "}" for f in fields) + r"\n"
    providers = {}
    for row in run("dpkg-query", "-W", "-f=" + fmt).decode().splitlines():
        name, arch, status, version, provides = row.split("\t")
        if status != "installed" or arch not in ("amd64", "all"):
            continue
        providers[name] = (name, version, version)
        for supplied in provides.split(", "):
            alias, _, value = supplied.partition(" (= ")
            if alias:
                providers.setdefault(alias, (name, version, value.rstrip(")")))
    packages = []
    for dep in pkg["depends"]:
        name, _, minimum = dep.partition(" (>= ")
        require(name in providers, "missing dependency " + name)
        actual, version, provided = providers[name]
        if minimum:
            require(provided, "unversioned provider")
            run("dpkg", "--compare-versions", provided, "ge", minimum[:-1])
        packages.append({"name": actual, "version": version})
    return packages


def preflight(state):
    root = slot(state)
    def probe(*args):
        return run("systemd-run", "--quiet", "--pipe", "--wait", "--collect", "-p", "RuntimeMaxSec=30",
                   "-p", "User=logsentry-fetch", "-p", "SupplementaryGroups=logsentry-config",
                   "-p", "ProtectSystem=strict", "-p", "PrivateNetwork=yes",
                   "-p", "NoNewPrivileges=yes", "-p", "PrivateTmp=yes", "-p", "SystemCallFilter=~@network-io",
                   "-p", "InaccessiblePaths=-/run/logsentry-control", "-E", "LD_BIND_NOW=1", "--", *args)
    identity = {k: state["current"][k] for k in b.IDENTITY}
    for path in b.ELF:
        require(b.decode(probe(root / path, "--build-identity")) == identity, "incorrect build")
    probe(root / "bin/logsentry", "validate-config", CONFIG)
    return b.digest(probe(root / "bin/logsentry", "rules", CONFIG, "export"))


def check_databases():
    for name in ("logsentry", "logsentry-gateway", "logsentry-control", "logsentry-approval"):
        for path in Path("/var/lib", name).glob("*.sqlite3"):
            require(path.is_file() and not path.is_symlink())
            source = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)
            copy = sqlite3.connect(":memory:")
            try:
                source.backup(copy)
                require(copy.execute("PRAGMA quick_check").fetchall() == [("ok",)], "database error")
            finally:
                copy.close()
                source.close()


def units():
    timers = run("systemctl", "list-units", "--all", "--plain", "--no-legend", "logsentry.timer",
                 "logsentry-notify.timer", "logsentry-job-*.timer").decode().splitlines()
    snapshot = {}
    for unit in SERVICES + [line.split()[0] for line in timers if line.strip()]:
        props = run("systemctl", "show", "-p", "ActiveState,UnitFileState,LoadState", unit).decode()
        info = dict(line.split("=", 1) for line in props.splitlines())
        require(info["LoadState"] in ("loaded", "masked") and info["ActiveState"] in ("active", "inactive"),
                "inconsistent service state")
        if info["ActiveState"] == "active":
            require(info["LoadState"] == "loaded")
            snapshot[unit] = info["UnitFileState"]
    return snapshot


def manage(action, snapshot, timers=False):
    names = [name for name in snapshot if name.endswith(".timer") == timers]
    if action == "stop":
        names.reverse()
    if names:
        run("systemctl", action, *names)


def drain(snapshot, lock):
    manage("stop", snapshot, timers=True)
    end = time.monotonic() + 300
    while time.monotonic() < end:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            time.sleep(1)
            continue
        pending = run("systemctl", "list-units", "--no-legend", "--plain",
                      "--state=active,activating,deactivating,reloading", "logsentry.service",
                      "logsentry-notify.service", "logsentry-job-*.service", "logsentry-audit-*.service",
                      "logsentry-plan-*.service")
        if not pending.strip():
            require(units() == {k: v for k, v in snapshot.items() if not k.endswith(".timer")},
                    "services changed during drain")
            return
        time.sleep(1)
    raise TimeoutError("audit still active")


def healthy(snapshot, base):
    for name in snapshot:
        if not name.endswith(".service"):
            continue
        pid = int(run("systemctl", "show", "-p", "MainPID", "--value", name, timeout=3))
        if not pid or os.readlink(f"/proc/{pid}/exe") != str(base / "bin" / name[:-8]):
            return False
        if name in SOCKETS and not Path(SOCKETS[name]).is_socket():
            return False
        if base != Path("/usr") and name in ("logsentry-gatewayd.service", "logsentry-control-agent.service"):
            if not Path("/run", "logsentry-gateway" if name.startswith("logsentry-gateway") else "logsentry-control",
                        f"probe-{pid}").exists():
                return False
    return "logsentry-control-broker.socket" not in snapshot or Path("/run/logsentry-control/broker.sock").is_socket()


def restart(snapshot, base):
    replace(Path("/run/logsentry-update-trial"), b"trial")
    manage("start", snapshot)
    end = time.monotonic() + 45
    consecutive = 0
    while time.monotonic() < end:
        try:
            if healthy(snapshot, base):
                consecutive += 1
                if consecutive == 3:
                    check_databases()
                    return
            else:
                consecutive = 0
        except (OSError, subprocess.SubprocessError):
            consecutive = 0
        time.sleep(1)
    raise TimeoutError("service health check failed")


def database():
    db = sqlite3.connect(DATA / "state.sqlite3")
    db.executescript("""
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY,hash TEXT NOT NULL,phase TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS permits(nonce TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS versions(seq INTEGER,recipe INTEGER,sha TEXT,manifest TEXT,
                                           PRIMARY KEY(seq,recipe));
    """)
    return db


def get(db, key):
    row = db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    return b.decode(row[0]) if row else None


def save(db, key, obj):
    db.execute("INSERT OR REPLACE INTO state VALUES(?,?)", (key, json.dumps(obj)))


def progress(state, task, phase, receipt=None):
    status = {"update_task": task, "update_phase": phase}
    if state:
        status["bundle1"] = {"current": state["current"], "high": state["high"], "pilot": (TRUST/"pilot").is_file()}
    if phase == "done":
        status["receipt"] = receipt
    replace(STATUS, json.dumps(status).encode())


def checkpoint(db, tx, stage):
    tx["phase"] = stage
    with db:
        save(db, "pending", tx)
        db.execute("UPDATE tasks SET phase=? WHERE id=?", (stage, tx["id"]))
    progress(get(db, "installed"), tx["id"], stage)


def admit(db, cmd, doc, state):
    args = cmd["args"]
    selector = args["target"]["channel"]
    t = int(time.time())
    start, end = (int(datetime.datetime.strptime(args[k], "%Y-%m-%dT%H:%M:%SZ")
                      .replace(tzinfo=datetime.timezone.utc).timestamp()) for k in ("window_start", "window_end"))
    require(start <= t and t + 45 < end and platform() == args["platform"], "window or platform changed")
    node = {"server_id": cmd["server_id"], "node_key_id": args["node_key_id"], "fingerprint": args["fingerprint"],
            "bundle1": {**state, "pilot": (TRUST / "pilot").is_file()}}
    action, locked = pinned(doc, selector, node)
    require(all(args[k] == v for k, v in locked.items()), "selection changed")
    target = args["target"]
    history = db.execute("SELECT seq,recipe,sha,manifest FROM versions WHERE seq=? OR sha=?",
                         (target["build_seq"], target["sha"]))
    for seq, recipe, sha, manifest in history:
        require(seq == target["build_seq"] and sha == target["sha"] and
                (recipe != target["recipe"] or manifest == target["manifest_sha256"]), "conflicting historical release")
    require(not b.revoked(doc["disabled"], state["current"]), "original slot revoked")
    return action


def commit(db, tx):
    state = tx["new"]
    cur = state["current"]
    with db:
        save(db, "installed", state)
        db.execute("INSERT OR IGNORE INTO versions VALUES(?,?,?,?)",
                   (cur["build_seq"], cur["recipe"], cur["sha"], cur["manifest_sha256"]))
        tx["phase"] = "committed"
        save(db, "pending", tx)
        db.execute("UPDATE tasks SET phase='committed' WHERE id=?", (tx["id"],))


def fixed(path):
    return (Path("/usr") if path.startswith("bin/") else OPT) / path


def migrate_entries(tx, restore=False):
    for name, spec in tx["original"].items():
        dest = fixed(name)
        if restore:
            data = read_regular(DATA / "original" / name, spec["bytes"], spec["sha256"])
            replace(dest, data, spec["mode"])
        else:
            replace(dest, (BASE / "entry.py").read_bytes(), 0o755)


def finish(db, tx, success):
    state = get(db, "installed")
    task = tx["id"]
    receipt = None
    if success and "original" not in tx:
        if "receipt" not in tx:
            tx["receipt"] = b.decode(run(BASE / "verify", "--bundle-receipt", task))
            with db:
                save(db, "pending", tx)
        receipt = tx["receipt"]
    phase = "done" if success else "failed"
    if "original" in tx:
        phase = "enrolled" if success else "failed"
    GATE.unlink(missing_ok=True)
    Path("/run/logsentry-update-trial").unlink(missing_ok=True)
    sync_dir(OPT)
    manage("start", tx.get("units", {}), timers=True)
    progress(state, task, phase, receipt)
    with db:
        db.execute("UPDATE tasks SET phase=? WHERE id=?", (phase, task))
        db.execute("DELETE FROM state WHERE key='pending'")


def recover(db):
    tx = get(db, "pending")
    if tx is None:
        require(not GATE.exists(), "manual recovery required")
        return
    state = get(db, "installed")
    committed = tx["phase"] == "committed"
    if tx["phase"] in ("prepared", "committed"):
        replace(GATE, b"recovering")
        if not committed:
            manage("stop", tx["units"])
        if state:
            check_slot(state)
            disabled = tx["disabled"]
            if not 0 <= time.time() - tx["checked"] < 900:
                disabled = catalog("revocations")["disabled"]
            require(not b.revoked(disabled, state["current"]), "recovery slot revoked")
            if committed:
                require(CURRENT.resolve(strict=True) == slot(state), "committed slot mismatch")
            else:
                switch_to(slot(state))
            restart(tx["units"], slot(state))
        else:
            migrate_entries(tx, restore=True)
            CURRENT.unlink(missing_ok=True)
            restart(tx["units"], Path("/usr"))
    finish(db, tx, committed)


def original_files():
    result = {}
    for name in b.FILES:
        src = fixed(name)
        info = src.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022)
        data = src.read_bytes()
        dest = DATA / "original" / name
        dest.parent.mkdir(exist_ok=True, parents=True)
        replace(dest, data, 0o600)
        result[name] = {"sha256": b.digest(data), "bytes": len(data), "mode": stat.S_IMODE(info.st_mode)}
    return result


def install(db, task, bridge=None):
    state = get(db, "installed")
    require(bool(state) != bool(bridge), "wrong enrollment state")
    if bridge:
        require(not CURRENT.exists() and not CURRENT.is_symlink())
        selector = bridge
        cmd = {}
    else:
        cmd = b.decode(run(BASE / "verify", "--verify-bundle", task))
        selector = cmd["args"]["target"]["channel"]
        require(CURRENT.resolve(strict=True) == slot(state))
        check_slot(state)
    command_hash = b.digest(json.dumps(cmd, sort_keys=True).encode())
    seen = db.execute("SELECT hash FROM tasks WHERE id=?", (task,)).fetchone()
    if seen:
        require(seen[0] == command_hash, "conflicting task")
        return
    tx = {"id": task}
    with db:
        db.execute("INSERT INTO tasks VALUES(?,?,'accepted')", (task, command_hash))
        save(db, "pending", dict(tx, phase="accepted"))
    try:
        progress(state, task, "verifying")
        doc = catalog(selector)
        r, os_id = doc["release"], platform()
        pkg = r["platforms"][os_id]
        cur = b.installed(doc, os_id)
        if bridge:
            require(selector in ("stable", b.candidate(r)) and not b.revoked(doc["disabled"], cur))
            high = cur
        else:
            action = admit(db, cmd, doc, state)
            if action == "current":
                return finish(db, tx, True)
            if action == "rollback":
                with db:
                    db.execute("INSERT INTO permits VALUES(?)", (doc["permit"]["nonce"],))
            high = b.high_water(action, state["high"], cur)
        tx["new"] = {"current": cur, "files": pkg["files"], "high": high}
        dependencies(pkg)
        stage(r, tx["new"])
        config_hash = b.digest(CONFIG.read_bytes())
        rules = preflight(tx["new"])
        if state:
            require(rules == preflight(state), "effective rules changed")
        check_databases()
        tx["units"] = units()
        checkpoint(db, tx, "draining")
        replace(GATE, b"draining")
        with (OPT / "exec.lock").open("rb") as lock:
            drain(tx["units"], lock)
            fresh = catalog(selector)
            require(fresh["manifest_sha256"] == cur["manifest_sha256"] and fresh["selection"] == doc["selection"]
                    and not b.revoked(fresh["disabled"], cur), "selection changed")
            if state:
                require(cmd == b.decode(run(BASE / "verify", "--verify-bundle", task)))
                admit(db, cmd, fresh, state)
                check_slot(state)
            else:
                tx["original"] = original_files()
            tx.update(disabled=fresh["disabled"], checked=time.time())
            require(b.digest(CONFIG.read_bytes()) == config_hash, "configuration changed")
            dependencies(pkg)
            check_slot(tx["new"])
            checkpoint(db, tx, "prepared")
            manage("stop", tx["units"])
            if state:
                admit(db, cmd, fresh, state)
            switch_to(slot(tx["new"]))
            if bridge:
                migrate_entries(tx)
            restart(tx["units"], slot(tx["new"]))
            commit(db, tx)
        finish(db, tx, True)
    except BaseException:
        recover(db)
        raise


def main(args):
    if len(args) == 3 and args[0] == "preview":
        print(json.dumps(preview(catalog(args[1]), args[1], b.decode(args[2])), ensure_ascii=False))
    elif args == ["prefetch"]:
        doc = catalog("stable")
        os_id = platform()
        cur = b.installed(doc, os_id)
        require(not b.revoked(doc["disabled"], cur))
        if not (CACHE / cur["package_sha256"]).exists():
            fetch(b.candidate(doc["release"]), os_id, doc["release"]["platforms"][os_id])
    elif len(args) == 3 and args[0] == "fetch" and os.geteuid() != 0:
        pkg = b.decode(sys.stdin.buffer.read(262144))
        require(b.hex_id(pkg["sha256"]))
        fetch(args[1], args[2], pkg)
    elif len(args) == 3 and args[0] == "unpack" and os.geteuid() != 0:
        b.unpack(sys.stdin.buffer, Path(args[1]), {"files": b.decode(args[2])})
    elif os.geteuid() == 0:
        with (DATA / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            db = database()
            if args == ["recover"]:
                recover(db)
            elif len(args) == 2 and get(db, "pending") is None and not GATE.exists():
                if args[0] == "install" and b.hex_id(args[1], 32):
                    install(db, args[1])
                elif args[0] == "enroll":
                    install(db, os.urandom(16).hex(), args[1])
                else:
                    sys.exit(2)
            else:
                sys.exit(2)
    else:
        sys.exit(2)


if __name__ == "__main__":
    main(sys.argv[1:])
