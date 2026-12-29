import copy
import io
import json
import time
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bundle as b
import switch

PLATFORM = "debian-13-amd64"


def release(seq, recipe=1, version="2.4.3", sha="a"):
    files = [{"path": name, "mode": "0755", "bytes": 3, "sha256": b.digest(b"new")} for name in b.FILES]
    abi = {name: {"needed": ["libc.so.6"], "symbols": ["GLIBC_2.34"]} for name in b.ELF}
    platforms = {p: {"asset": f"logsentry-b{seq}-r{recipe}-{p}.tar.gz", "bytes": 100, "expanded": 30,
                     "sha256": b.digest(f"{seq}:{recipe}:{p}".encode()), "files": files, "abi": abi,
                     "depends": ["libc6 (>= 2.34)"], "evidence_sha256": "d"*64} for p in b.PLATFORMS}
    return {"schema": 1, "repo": b.REPO, "version": version, "sha": sha*40, "build_seq": seq, "recipe": recipe,
            "wire": [1], "installer_min": 2, "data_epoch": 1, "state_rw": [1],
            "upgrade_from": [{"sha": "a"*40, "build_seq": 1}], "platforms": platforms}


def catalog(r):
    return {"release": r, "selection": 3, "manifest_sha256": b.digest(json.dumps(r).encode()), "disabled": []}


class UpdateTest(unittest.TestCase):
    def setUp(self):
        self.old = b.installed(catalog(release(1)), PLATFORM)
        self.new = catalog(release(2, sha="b"))
        self.node = "web01"
        self.key = "1"*16

    def decide(self, new, old=None, high=None, selector="stable", used=()):
        old = old or self.old
        return b.authorize(new, selector, old, high or old, self.node, self.key, 100, used)

    def test_reject_old_source_frontend(self):
        for args in (["latest"], ["apply", "a"*40, "b"*32], ["build", "b"*40]):
            result = subprocess.run([sys.executable, "-I", str(ROOT/"scripts/update-node.py"), *args],
                                    capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 2)

    def test_reject_invalid(self):
        for field, value in (("schema", True), ("repo", "other"), ("upgrade_from", []), ("wire", [2]),
                             ("sha", "C"*40), ("version", "2.04.4"), ("recipe", 0), ("build_seq", False),
                             ("installer_min", 4), ("state_rw", [2]), ("data_epoch", 2), ("url", "x")):
            data = copy.deepcopy(self.new)
            data["release"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.decide(data)
        with self.assertRaises(ValueError):
            b.decode('{"a":{"sha":1,"sha":2}}')
        for field, value in (("asset", "../x"), ("expanded", 2**30), ("bytes", 0), ("sha256", "x"),
                             ("files", []), ("abi", {}), ("depends", [])):
            data = copy.deepcopy(self.new)
            data["release"]["platforms"][PLATFORM][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.decide(data)
        for field in ("platforms", "files"):
            data = copy.deepcopy(self.new)
            if field == "platforms":
                del data["release"]["platforms"]["ubuntu-22.04-amd64"]
            else:
                files = data["release"]["platforms"][PLATFORM]["files"]
                files[-1] = files[0]
            with self.assertRaises(ValueError):
                self.decide(data)

    def test_high_water_and_identity(self):
        self.assertEqual(self.decide(self.new), "upgrade")
        self.assertEqual(self.decide(catalog(release(1, 2))), "upgrade")
        self.assertEqual(self.decide(catalog(release(1))), "current")
        for target in (release(2), release(1, 2, sha="b"), release(1, version="2.4.4"), release(2, version="2.3.99")):
            with self.assertRaises(ValueError):
                self.decide(catalog(target))
        high = b.installed(catalog(release(4, 2, "2.10.0", "c")), PLATFORM)
        for target in (release(3, version="3.0.0", sha="d"), release(5, version="2.9.9", sha="e"), release(4, 2, "2.10.1", "c")):
            with self.assertRaises(ValueError):
                self.decide(catalog(target), high=high)
        self.new["disabled"] = [self.new["manifest_sha256"]]
        with self.assertRaises(ValueError):
            self.decide(self.new)

    def test_rollback_requires_bound_unused_permit_and_preserves_high_water(self):
        old = b.installed(self.new, PLATFORM)
        target = catalog(release(1))
        permit = {"server_id": self.node, "node_key_id": self.key, "source": old["manifest_sha256"],
                  "target": target["manifest_sha256"], "nonce": "0"*32, "not_before": 80, "expires": 101}
        selector = "rollback/" + permit["target"] + "/" + permit["nonce"]
        with self.assertRaises(ValueError):
            self.decide(target, old, selector=selector)
        target.update(permit=permit, permit_sha256="e"*64)
        self.assertEqual(self.decide(target, old, selector=selector), "rollback")
        for key, value in (("source", "a"*64), ("target", "b"*64), ("server_id", "other"),
                           ("node_key_id", "c"*16), ("expires", 100), ("not_before", 101), ("nonce", "1"*32)):
            invalid = copy.deepcopy(target)
            invalid["permit"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.decide(invalid, old, selector=selector)
        with self.assertRaises(ValueError):
            self.decide(target, old, selector=selector, used=[permit["nonce"]])
        with self.assertRaises(ValueError):
            self.decide(target, old)
        target["disabled"] = [permit["target"]]
        with self.assertRaises(ValueError):
            self.decide(target, old, selector=selector)
        self.assertEqual(b.high_water("rollback", old, self.old), old)

    def test_waves_pilot_and_confirmation(self):
        node = {"server_id": self.node, "node_key_id": self.key, "fingerprint": "a"*64,
                "bundle1": {"current": self.old, "high": self.old, "pilot": False}}
        candidate = b.candidate(self.new["release"])
        with self.assertRaises(ValueError):
            switch.preview(self.new, candidate, [node])
        node["bundle1"]["pilot"] = True
        signed = switch.preview(self.new, candidate, [node])["nodes"][0]["args"]
        self.assertEqual(signed["target"]["channel"], candidate)
        nodes = [dict(node, server_id=str(i)) for i in range(7)] + [dict(node, server_id="_gateway")]
        with self.assertRaises(ValueError):
            switch.preview(self.new, "stable", nodes*7)
        def waves():
            return [n["args"]["wave"] for n in switch.preview(self.new, "stable", nodes)["nodes"]]
        self.assertEqual(waves(), [1,1,1,1,1,2,2,3])
        nodes[1]["tags"] = nodes[2]["tags"] = ["group:cache"]
        self.assertEqual(waves(), [1,1,2,2,2,2,2,3])
        for size in (10, 50):
            nodes = [dict(node, server_id=str(i)) for i in range(size)]
            self.assertEqual(waves(), [i//5+1 for i in range(size)])
            nodes = [dict(n, tags=["group:single"]) for n in nodes]
            self.assertEqual(waves(), list(range(1, size+1)))
        self.assertNotIn("args", switch.preview(catalog(release(1)), "stable", [node])["nodes"][0])
        args = switch.preview(self.new, "stable", [node])["nodes"][0]["args"]
        args.update(window_start="2020-01-01T00:00:00Z", window_end="2099-01-01T00:00:00Z")
        with tempfile.TemporaryDirectory() as tmp, patch.object(switch, "DATA", Path(tmp)), \
                patch.object(switch, "platform", return_value=PLATFORM):
            db = switch.database()
            try:
                cmd = {"args": args, "server_id": self.node}
                self.assertEqual(switch.admit(db, cmd, self.new, node["bundle1"]), "upgrade")
                for key, value in (("selection", 4), ("manifest_sha256", "b"*64)):
                    with self.assertRaises(ValueError):
                        switch.admit(db, cmd, dict(self.new, **{key: value}), node["bundle1"])
                args["window_end"] = "2021-01-01T00:00:00Z"
                with self.assertRaises(ValueError):
                    switch.admit(db, cmd, self.new, node["bundle1"])
            finally:
                db.close()

    def test_reinstall_and_changed_inputs(self):
        installed = {"current": self.old, "high": self.old}
        self.assertEqual(switch.enrollment(self.new, "stable", installed, PLATFORM), b.installed(self.new, PLATFORM))
        higher = dict(installed, high=b.installed(catalog(release(4, sha="c")), PLATFORM))
        with self.assertRaises(ValueError):
            switch.enrollment(self.new, "stable", higher, PLATFORM)
        with self.assertRaises(ValueError):
            switch.enrollment(dict(self.new, disabled=[self.old["manifest_sha256"]]),
                              "stable", installed, PLATFORM)
        self.assertEqual(switch.enrollment(catalog(release(1)), "stable", higher, PLATFORM), higher["high"])

    def test_cache_and_cpu(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(switch, "CACHE", Path(tmp)):
            pkg = {"sha256": b.digest(b"approved"), "bytes": 8}
            path = Path(tmp)/pkg["sha256"]
            path.write_bytes(b"corrupt!")
            self.assertFalse(switch.cache_valid(pkg))
            self.assertFalse(path.exists())
            path.write_bytes(b"approved")
            self.assertTrue(switch.cache_valid(pkg))
        with self.assertRaises(ValueError):
            switch.check_cpu("ubuntu-26.04-amd64", {"sse2"})
        switch.check_cpu("ubuntu-26.04-amd64", set("sse2 pni ssse3 sse4_1 sse4_2 popcnt cx16 lahf_lm".split()))

    def test_timer_inventory_ignores_only_unloaded_inactive_jobs(self):
        def props(*args):
            if args[1] == "list-units":
                return b"logsentry-job-old.timer not-found inactive dead\n"
            if args[-1] == "logsentry-job-old.timer":
                return b"LoadState=not-found\nActiveState=inactive\n"
            return b"LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n"
        with patch.object(switch, "run", side_effect=props):
            self.assertEqual(switch.units(), {})
        for state in (b"failed", b"activating"):
            with patch.object(switch, "run", return_value=b"LoadState=loaded\nActiveState="+state+b"\n"):
                with self.assertRaises(ValueError):
                    switch.units()

    def test_interval_recovery_and_scope(self):
        self.assertTrue(switch.missed({"due": 25, "last": 10}, 10, 30))
        self.assertFalse(switch.missed({"due": 25, "last": 10}, 26, 30))
        self.assertFalse(switch.missed({"due": 35, "last": 10}, 10, 30))
        def probe(*args):
            return str(args[-1]).encode()
        self.assertNotEqual(switch.rules_digest(probe, "exe", ["journal"]),
                            switch.rules_digest(probe, "exe", ["journal", "access"]))


    def test_rehearsal_does_not_require_writable_wal(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(switch, "DATA", Path(tmp)):
            path = Path(tmp).resolve()/"broker.db"
            paths = dict(gateway=path.parent/"none", approval=path.parent/"other", broker=path)
            original = sqlite3.connect(path)
            try:
                original.execute("PRAGMA journal_mode=WAL")
                original.execute("CREATE TABLE events(id INTEGER)")
                original.execute("INSERT INTO events VALUES(17)")
                original.commit()
                def probe(*args):
                    mount = next(str(arg) for arg in args if str(arg).startswith("BindReadOnlyPaths="))
                    target = Path(mount.split("=", 1)[1].rsplit(":", 1)[0])
                    copy = sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)
                    try:
                        self.assertEqual(copy.execute("PRAGMA journal_mode").fetchone(), ("delete",))
                        self.assertEqual(copy.execute("SELECT id FROM events").fetchone(), (17,))
                    finally:
                        copy.close()
                with patch.object(switch, "run", side_effect=probe) as run:
                    switch.check_databases(paths, Path("verifier"))
                    run.assert_called_once()
                self.assertEqual(original.execute("PRAGMA journal_mode").fetchone(), ("wal",))
            finally:
                original.close()

    @unittest.skipUnless(sys.platform == "linux", "requires Linux no-follow opens and directory fsync")
    def test_each_interrupted_migration_restores_all_originals(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = {}
            for i, name in enumerate(b.FILES):
                data = name.encode()
                backup = root/"original"/name
                backup.parent.mkdir(parents=True, exist_ok=True)
                backup.write_bytes(data)
                files[name] = dict(sha256=b.digest(data), bytes=len(data), mode=0o755)
            with patch.object(switch, "DATA", root), patch.object(switch, "fixed", side_effect=lambda name: root/Path(name).name):
                db = switch.database()
                try:
                    for i in range(len(files)+1):
                        for n, name in enumerate(files):
                            switch.fixed(name).write_bytes(b"entry" if n < i else name.encode())
                        tx = {"original": files, "migrated": list(files)[:i]}
                        switch.migrate_entries(tx, restore=True, db=db)
                        self.assertEqual(switch.get(db, "pending")["restored"], list(files))
                        for name in files:
                            self.assertEqual(switch.fixed(name).read_bytes(), name.encode())
                finally:
                    db.close()

    def test_recovery_uses_only_durable_commit(self):
        for stage in ("draining", "prepared", "committed", "revoked"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(switch, "DATA", Path(tmp)), patch.object(switch, "GATE", Path(tmp)/"gate"), \
                    patch.object(switch, "replace"), patch.object(switch, "manage") as manage, \
                    patch.object(switch, "check_slot"), patch.object(switch, "restart") as start, \
                    patch.object(switch, "CURRENT") as current, \
                    patch.object(switch, "switch_to") as select, patch.object(switch, "finish") as finish:
                db = switch.database()
                old = {"current": self.old, "high": self.old}
                slot = b.installed(self.new, PLATFORM)
                new = {"current": slot, "high": slot}
                tx = {"id": "1"*32, "new": new, "units": {}, "disabled": [], "checked": time.time()}
                if stage == "revoked":
                    tx["disabled"] = [self.old["package_sha256"]]
                with db:
                    switch.save(db, "installed", old)
                    switch.save(db, "pending", dict(tx, phase="draining" if stage == "draining" else "prepared"))
                if stage == "committed":
                    switch.commit(db, tx)
                    current.resolve.return_value = switch.slot(new)
                db.close()
                db = switch.database()
                try:
                    if stage == "revoked":
                        with self.assertRaises(ValueError):
                            switch.recover(db)
                        finish.assert_not_called()
                        select.assert_not_called()
                        continue
                    switch.recover(db)
                    self.assertEqual(finish.call_args.args[-1], stage == "committed")
                    if stage != "prepared":
                        select.assert_not_called()
                        manage.assert_not_called()
                    else:
                        select.assert_called_once_with(switch.slot(old))
                    if stage == "committed":
                        start.assert_called_once_with({}, switch.slot(new))
                finally:
                    db.close()

    def test_only_ten_regular_files(self):
        for bad in ("../escape", "/bin/x", b.FILES[0], "link", "extra", "mode", "hash", None):
            data = io.BytesIO()
            with tarfile.open(fileobj=data, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
                for i, path in enumerate(b.FILES):
                    info = tarfile.TarInfo(path)
                    info.mode = 0o755
                    info.size = 3
                    if i == 1 and bad:
                        if bad == "link":
                            info.type = tarfile.SYMTYPE
                        elif bad == "mode":
                            info.mode = 0o777
                        elif bad != "hash":
                            info.name = bad
                    tar.addfile(info, io.BytesIO(b"bad" if bad == "hash" else b"new"))
            data.seek(0)
            with tempfile.TemporaryDirectory() as tmp:
                def extract():
                    b.unpack(data, Path(tmp), self.new["release"]["platforms"][PLATFORM])
                if bad:
                    with self.subTest(bad=bad), self.assertRaises(ValueError):
                        extract()
                else:
                    extract()
                    for path in b.FILES:
                        self.assertEqual((Path(tmp)/path).read_bytes(), b"new")


if __name__ == "__main__":
    unittest.main()
