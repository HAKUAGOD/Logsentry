#!/usr/bin/python3 -I
"""Run the build-side pack step without any publishing credentials."""
import argparse
from contextlib import closing
import gzip
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import bundle as b
from bundle import require
from switch import dependencies, platform


def output(*cmd, **kwargs):
    return subprocess.check_output(cmd, text=True, **kwargs).strip()


def encode(data):
    return json.dumps(data, separators=(",", ":"), sort_keys=True).encode()


def plan(path, base, head, rebuild):
    require(b.hex_id(base, 40) and b.hex_id(head, 40))
    with closing(sqlite3.connect(path, timeout=60)) as db, db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS heads(base TEXT PRIMARY KEY, sha TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS commits(seq INTEGER PRIMARY KEY AUTOINCREMENT,sha TEXT UNIQUE);
            CREATE TABLE IF NOT EXISTS builds(seq INTEGER,recipe INTEGER,lease INTEGER DEFAULT 0,
                manifest TEXT,sources TEXT,PRIMARY KEY(seq,recipe));
            BEGIN IMMEDIATE;
        """)
        row = db.execute("SELECT base,sha FROM heads").fetchone()
        prev = row[1] if row else base
        require(not row or row[0] == base, "changed ledger baseline")
        output("git", "merge-base", "--is-ancestor", prev, head)
        commits = output("git", "rev-list", "--reverse", "--topo-order", prev + ".." + head).splitlines()
        if not row:
            commits.insert(0, base)
        for sha in commits:
            seq = db.execute("INSERT INTO commits(sha) VALUES(?)", (sha,)).lastrowid
            db.execute("INSERT INTO builds(seq,recipe) VALUES(?,1)", (seq,))
        db.execute("INSERT OR REPLACE INTO heads VALUES(?,?)", (base, head))
        if rebuild:
            seq, = db.execute("SELECT seq FROM commits WHERE sha=?", (rebuild,)).fetchone()
            db.execute("INSERT INTO builds(seq,recipe) SELECT ?,MAX(recipe)+1 FROM builds WHERE seq=?", (seq, seq))
        # A failed historical baseline with no prior release cannot satisfy
        # the N-1 drill. Keep its original failure visible and never substitute
        # artifacts from a newer commit on a scheduled retry.
        missing = db.execute("SELECT seq,recipe FROM builds b WHERE manifest IS NULL AND sources='[]' "
                             "AND EXISTS (SELECT 1 FROM builds WHERE manifest IS NOT NULL AND seq>b.seq)").fetchall()
        for seq, recipe in missing:
            print(f"::warning::b{seq}-r{recipe} remains unpublished: no historical predecessor", file=sys.stderr)
        tasks = db.execute("SELECT seq,recipe,sha,sources FROM builds JOIN commits USING(seq) "
                           "WHERE manifest IS NULL AND lease<? ORDER BY lease,seq,recipe", (int(time.time()),))
        task = next((row for row in tasks if row[:2] not in missing), None)
        if not task:
            return
        seq, recipe, sha, locked = task
        # Retries use the same compatibility list even if another candidate has since shipped.
        sources = b.decode(locked) if locked else []
        if not locked:
            for n, source in db.execute("SELECT DISTINCT seq,sha FROM builds JOIN commits USING(seq) WHERE "
                                        "manifest IS NOT NULL AND seq<=? ORDER BY seq DESC", (seq,)):
                if subprocess.run(["git", "merge-base", "--is-ancestor", source, sha]).returncode == 0:
                    sources.append({"build_seq": n, "sha": source})
                    if len(sources) == 3:
                        break
        db.execute("UPDATE builds SET sources=?,lease=? WHERE seq=? AND recipe=?",
                   (json.dumps(sources), int(time.time())+7200, seq, recipe))
        if sources:
            source = sources[0]
            db.execute("CREATE TABLE IF NOT EXISTS predecessors(seq INTEGER,recipe INTEGER,old_recipe INTEGER,"
                       "manifest TEXT,PRIMARY KEY(seq,recipe))")
            db.execute("INSERT OR IGNORE INTO predecessors SELECT ?,?,recipe,manifest FROM builds WHERE seq=? "
                       "AND manifest IS NOT NULL ORDER BY recipe DESC LIMIT 1", (seq, recipe, source["build_seq"]))
            old_recipe, old_hash = db.execute("SELECT old_recipe,manifest FROM predecessors WHERE seq=? AND recipe=?",
                                              (seq, recipe)).fetchone()
            print("previous=" + encode(dict(source, recipe=old_recipe, manifest=old_hash)).decode())
        print("bundle=" + encode({"sha": sha, "build_seq": seq, "recipe": recipe, "upgrade_from": sources}).decode())


def record(path, manifest):
    raw = Path(manifest).read_bytes()
    r = b.decode(raw)
    b.validate(r)
    with closing(sqlite3.connect(path)) as db, db:
        sha = b.digest(raw)
        cursor = db.execute("UPDATE builds SET manifest=? WHERE seq=? AND recipe=? AND "
                            "(manifest IS NULL OR manifest=?) AND seq=(SELECT seq FROM commits WHERE sha=?)",
                            (sha, r["build_seq"], r["recipe"], sha, r["sha"]))
        require(cursor.rowcount == 1, "conflicting publication")
        locked, = db.execute("SELECT sources FROM builds WHERE seq=? AND recipe=?",
                             (r["build_seq"], r["recipe"])).fetchone()
        require(b.decode(locked) == r["upgrade_from"], "changed upgrade paths")


def elf_info(binary):
    data = output("readelf", "-WhldV", binary)
    require("ELF64" in data and "Advanced Micro Devices X86-64" in data and
            "Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]" in data and
            "(RPATH)" not in data and "(RUNPATH)" not in data, "unexpected ELF layout")
    needed = sorted(re.findall(r"\(NEEDED\).*?\[([^]]+)\]", data))
    require(needed and all(re.fullmatch(r"lib[a-zA-Z0-9_.+-]+", name) for name in needed))
    return {"needed": needed, "symbols": sorted(set(re.findall(r"Name: ([^\s]+)", data)))}


def depends(paths):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "debian"
        root.mkdir()
        (root / "control").write_text("Source: logsentry\n\nPackage: logsentry\nArchitecture: amd64\n")
        deps = output("dpkg-shlibdeps", "-O", *paths, cwd=tmp).split("=", 1)[1].split(", ")
    return sorted(set(deps + ["bash", "python3", "openssl", "ca-certificates", "qrencode", "util-linux",
                              "systemd", "coreutils", "tar", "gzip"]))


def pack(job, build, dest, os_id):
    require(platform() == os_id)
    build = Path(build).resolve()
    dest = Path(dest)
    dest.mkdir(exist_ok=True)
    listing = b.decode(output("ctest", "--test-dir", build, "--show-only=json-v1"))
    require({"logsentry_tests", "update_tests"} <= {t["name"] for t in listing["tests"]})
    log = output("ctest", "--test-dir", build, "--output-on-failure", "--no-tests=error")
    require("Not Run" not in log and "Skipped" not in log and "Disabled" not in log and
            all(re.search(name + r"\s+\.*\s*Passed", log) for name in ("logsentry_tests", "update_tests")),
            "required tests missing or skipped")
    paths = {name: (build if name in b.ELF else Path("scripts")) / Path(name).name for name in b.FILES}
    expected = b.decode(output(build / "logsentry", "--build-identity"))
    for key in ("sha", "build_seq", "recipe"):
        require(expected[key] == job[key], "incorrect source or recipe")
    abi = {}
    for name in b.ELF:
        require(b.decode(output(paths[name], "--build-identity")) == expected)
        abi[name] = elf_info(paths[name])
    name = f"logsentry-{b.build_id(job)}-{os_id}.tar.gz"
    files = []
    with gzip.GzipFile(filename=str(dest/name), mode="wb", mtime=0) as stream, \
            tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path, source in paths.items():
            require(source.is_file() and not source.is_symlink())
            data = source.read_bytes()
            info = tarfile.TarInfo(path)
            info.mode, info.size = 0o755, len(data)
            tar.addfile(info, io.BytesIO(data))
            files.append({"path": path, "mode": "0755", "sha256": b.digest(data), "bytes": len(data)})
    blob = (dest/name).read_bytes()
    deps = depends([paths[n] for n in b.ELF])
    report = {"identity": expected, "platform": os_id, "asset": name, "sha256": b.digest(blob),
              "bytes": len(blob), "expanded": sum(f["bytes"] for f in files), "files": files, "abi": abi,
              "depends": deps}
    (dest/(os_id+".json")).write_bytes(encode(report))
    sbom = dependencies(report)
    (dest/(os_id+".sbom.json")).write_bytes(encode({"packages": sbom, "files": files}))


def prepare(job, dest, previous, os_id):
    # Use only the pinned ancestor. The disposable TUF repository signs the
    # provisional reports, never synthetic replacement binaries or a moving main.
    previous = b.decode(previous)
    dest = Path(dest)
    require(os_id in b.PLATFORMS and b.hex_id(previous["manifest"]))
    require({k: previous[k] for k in ("sha", "build_seq")} in job["upgrade_from"])
    tag = "build-" + b.build_id(previous)[1:] + "-" + previous["sha"]
    def download(name, path, sha):
        url = f"https://github.com/{b.REPO}/releases/download/{tag}/{name}"
        output("curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
               "--retry", "3", "--max-time", "90", "--max-filesize", str(64 << 20), "-o", path, url)
        require(b.digest(path.read_bytes()) == sha, "historical asset digest mismatch")
    download("release.json", dest/"old.json", previous["manifest"])
    old = b.decode((dest/"old.json").read_bytes())
    b.validate(old)
    require(all(old[k] == previous[k] for k in ("sha", "build_seq", "recipe")))
    pkg = old["platforms"][os_id]
    download(pkg["asset"], dest/pkg["asset"], pkg["sha256"])
    (dest/"history").mkdir()
    output("git", "archive", "-o", dest/"inputs.tar", previous["sha"],
           "CMakeLists.txt", "scripts", "config", "systemd", "prompts")
    output("tar", "xf", dest/"inputs.tar", "-C", dest/"history")
    r = {"schema": 1, "repo": b.REPO, "installer_min": 3, "wire": [1], "data_epoch": 1,
         "state_rw": [1], "platforms": {}, **job}
    for p in b.PLATFORMS:
        raw = (dest/(p+".json")).read_bytes()
        report = b.decode(raw)
        identity = report.pop("identity")
        r.setdefault("version", identity["version"])
        require(all(identity[k] == r[k] for k in b.IDENTITY) and report.pop("platform") == p)
        r["platforms"][p] = dict(report, evidence_sha256=b.digest(raw))
    b.validate(r)
    (dest/"new.json").write_bytes(encode(r))


def assemble(job, dest):
    dest = Path(dest)
    r = {"schema": 1, "repo": b.REPO, "installer_min": 3, "wire": [1], "data_epoch": 1, "state_rw": [1],
         "platforms": {}, **job}
    for source in job["upgrade_from"]:
        output("git", "merge-base", "--is-ancestor", source["sha"], job["sha"])
    for p in b.PLATFORMS:
        pkg = b.decode((dest/(p+".json")).read_bytes())
        identity = pkg.pop("identity")
        r.setdefault("version", identity["version"])
        require(pkg.pop("platform") == p and all(identity[k] == r[k] for k in b.IDENTITY))
        asset = f"logsentry-{b.build_id(job)}-{p}.tar.gz"
        require(pkg["asset"] == asset and (dest/asset).stat().st_size == pkg["bytes"] <= 64 << 20)
        require(b.digest((dest/asset).read_bytes()) == pkg["sha256"])
        bootstrap = f"bootstrap-{b.build_id(job)}-{p}.tar.gz"
        proof = {"job": job, "platform": p, "sha256": pkg["sha256"],
                 "bootstrap": b.digest((dest/bootstrap).read_bytes()),
                 "sbom": b.digest((dest/(p+".sbom.json")).read_bytes())}
        for tier in ("minimum", "patched"):
            evidence = b.decode((dest/f"{p}.{tier}.json").read_bytes())
            prev = b.decode(os.environ["PREVIOUS"])
            require(evidence == {"identity": identity, "platform": p, "tier": tier, "sha256": pkg["sha256"],
                                 "runner": os.environ["GITHUB_SHA"],
                                 "runner_sha256": b.digest(Path("packaging/hosted.sh").read_bytes()),
                                 "bootstrap": proof["bootstrap"],
                                 "previous": evidence["previous"], "previous_manifest": prev["manifest"],
                                 "passed": ["fresh", "prefetch-repair", "reinstall", "bridge", "approval", "commit", "receipt",
                                            "rollback-denied", "rollback", "high-water", "no-compiler"]})
            require(all(evidence["previous"][k] == prev[k] for k in ("sha", "recipe", "build_seq")))
            proof[tier] = evidence
        pkg["evidence_sha256"] = b.digest(encode(proof))
        (dest/(p+".proof.json")).write_bytes(encode(proof))
        r["platforms"][p] = pkg
    b.validate(r)
    require(len(encode(r)) <= 256 << 10)
    (dest/"release.json").write_bytes(encode(r))


if __name__ == "__main__":
    os.environ["LC_ALL"] = "C"
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("plan", "record", "pack", "prepare", "assemble"))
    parser.add_argument("args", nargs="+")
    args = parser.parse_args()
    if args.action in ("pack", "prepare", "assemble"):
        args.args[0] = b.decode(args.args[0])
    globals()[args.action](*args.args)
