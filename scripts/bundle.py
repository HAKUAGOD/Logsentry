"""Shared format for build-time packaging and the separately provisioned switcher."""
import gzip
import hashlib
import json
import re
import tarfile

REPO = "HAKUAGOD/Logsentry"
PLATFORMS = ("debian-13-amd64", "ubuntu-22.04-amd64", "ubuntu-24.04-amd64", "ubuntu-26.04-amd64")
ELF = ("bin/logsentry", "bin/logsentry-control", "bin/logsentry-approvald", "bin/logsentry-gatewayd",
       "bin/logsentry-control-agent", "bin/logsentry-control-broker")
FILES = ELF + ("bin/logsentryctl", "admin/telegram-admin.sh", "admin/uninstall.sh", "admin/update-node.py")
IDENTITY = ("sha", "version", "build_seq", "recipe")
MAX_EXPANDED = 256 << 20


def require(ok, message="invalid release"):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def decode(data):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate key")
        return obj
    return json.loads(data, object_pairs_hook=unique)


def number(value, maximum=2**53-1):
    return type(value) is int and 0 < value <= maximum


def hex_id(value, length=64):
    return isinstance(value, str) and len(value) == length and re.fullmatch("[0-9a-f]+", value)


def semver(text):
    # This project publishes numeric CMake versions. CI candidates use a separate channel.
    require(isinstance(text, str) and re.fullmatch(r"(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}", text))
    return tuple(map(int, text.split(".")))


def build_id(r):
    return f"b{r['build_seq']}-r{r['recipe']}"


def candidate(r):
    return f"candidate/{r['sha']}/{build_id(r)}"


def validate(r):
    require(set(r) == {"schema", "repo", *IDENTITY, "installer_min", "wire", "data_epoch", "state_rw",
                       "upgrade_from", "platforms"})
    require(type(r["schema"]) is int and r["schema"] == 1 and r["repo"] == REPO and hex_id(r["sha"], 40))
    semver(r["version"])
    require(number(r["build_seq"]) and number(r["recipe"], 999999999) and number(r["installer_min"], 2))
    for key in ("wire", "state_rw"):
        require(type(r[key]) is list and all(number(v) for v in r[key]) and 1 in r[key])
    require(number(r["data_epoch"], 1) and type(r["upgrade_from"]) is list)
    for source in r["upgrade_from"]:
        require(set(source) == {"sha", "build_seq"} and hex_id(source["sha"], 40)
                and number(source["build_seq"], r["build_seq"]))
    require(set(r["platforms"]) == set(PLATFORMS), "incomplete platform matrix")
    for os_id, pkg in r["platforms"].items():
        validate_package(r, os_id, pkg)


def validate_package(r, os_id, pkg):
    require(set(pkg) == {"asset", "bytes", "expanded", "sha256", "files", "abi", "depends", "evidence_sha256"})
    require(pkg["asset"] == f"logsentry-{build_id(r)}-{os_id}.tar.gz")
    require(number(pkg["bytes"], 64 << 20) and number(pkg["expanded"], MAX_EXPANDED)
            and hex_id(pkg["sha256"]) and hex_id(pkg["evidence_sha256"]))
    require(type(pkg["depends"]) is list and pkg["depends"] and all(
        re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?: \(>= [a-zA-Z0-9.+:~_-]+\))?", dep) for dep in pkg["depends"]))
    require(set(pkg["abi"]) == set(ELF))
    for elf in pkg["abi"].values():
        require(set(elf) == {"needed", "symbols"} and all(
            type(items) is list and items and all(isinstance(v, str) and v for v in items)
            for items in elf.values()))
    files = pkg["files"]
    require(len(files) == len(FILES) and {v["path"] for v in files} == set(FILES))
    for entry in files:
        require(set(entry) == {"path", "mode", "bytes", "sha256"} and entry["mode"] == "0755"
                and number(entry["bytes"], MAX_EXPANDED) and hex_id(entry["sha256"]))
    require(sum(e["bytes"] for e in files) == pkg["expanded"])


def installed(doc, platform):
    r = doc["release"]
    return {**{k: r[k] for k in IDENTITY}, "manifest_sha256": doc["manifest_sha256"],
            "platform": platform, "package_sha256": r["platforms"][platform]["sha256"],
            "state_rw": r["state_rw"], "data_epoch": r["data_epoch"]}


def revoked(disabled, slot):
    require(type(disabled) is list and all(hex_id(v) for v in disabled), "invalid revocations")
    return slot["manifest_sha256"] in disabled or slot["package_sha256"] in disabled


def authorize(doc, selector, old, high, server, key, now, used):
    r = doc["release"]
    validate(r)
    require(hex_id(doc["manifest_sha256"]) and number(doc["selection"]))
    new = installed(doc, old["platform"])
    require(not revoked(doc["disabled"], new), "release revoked")
    require(old["data_epoch"] in new["state_rw"] and new["data_epoch"] in old["state_rw"], "incompatible data")
    target = (new["build_seq"], new["recipe"])
    for known in (old, high):
        same = new["build_seq"] == known["build_seq"]
        require(same == (new["sha"] == known["sha"]), "build sequence reused or changed")
        if same and new["recipe"] == known["recipe"]:
            require(new == known, "release identity conflict")
    if selector.startswith("rollback/"):
        permit = doc.get("permit", {})
        require(set(permit) == {"server_id", "node_key_id", "source", "target", "nonce", "not_before", "expires"}
                and hex_id(doc["permit_sha256"]) and hex_id(permit["nonce"], 32)
                and selector == "rollback/" + new["manifest_sha256"] + "/" + permit["nonce"]
                and permit["source"] == old["manifest_sha256"] and permit["target"] == new["manifest_sha256"]
                and permit["server_id"] == server and permit["node_key_id"] == key
                and number(permit["not_before"]) and number(permit["expires"])
                and permit["not_before"] <= now < permit["expires"] and permit["nonce"] not in used
                and target < (old["build_seq"], old["recipe"]), "invalid rollback permit")
        return "rollback"
    require(selector in ("stable", candidate(r)) and "permit" not in doc)
    if old == new:
        return "current"
    require(target > (high["build_seq"], high["recipe"]) and semver(new["version"]) >= semver(high["version"]),
            "below committed high-water mark")
    require({"sha": old["sha"], "build_seq": old["build_seq"]} in r["upgrade_from"], "unsupported upgrade path")
    return "upgrade"


def high_water(action, high, new):
    return new if action == "upgrade" else high


def unpack(stream, dest, pkg):
    # Read one raw ustar header at a time. tarfile iteration otherwise hides extended headers.
    pending = {entry["path"]: entry for entry in pkg["files"]}
    with gzip.GzipFile(fileobj=stream, mode="rb") as archive:
        while pending:
            header = archive.read(512)
            require(header[257:265] == b"ustar\x0000")
            try:
                entry = tarfile.TarInfo.frombuf(header, "ascii", "strict")
            except tarfile.HeaderError as exc:
                raise ValueError("invalid archive") from exc
            spec = pending.pop(entry.name, None)
            require(spec and entry.type == tarfile.REGTYPE and entry.mode == 0o755 and not entry.linkname
                    and entry.size == spec["bytes"], "unexpected archive member")
            path = dest / entry.name
            path.parent.mkdir(exist_ok=True)
            sha = hashlib.sha256()
            remaining = entry.size
            with path.open("xb") as output:
                while remaining:
                    block = archive.read(min(remaining, 65536))
                    require(block)
                    remaining -= len(block)
                    sha.update(block)
                    output.write(block)
            require(sha.hexdigest() == spec["sha256"] and archive.read(-entry.size % 512) == bytes(-entry.size % 512))
        padding = archive.read(11265)
        require(1024 <= len(padding) <= 11264 and not any(padding), "unexpected archive trailer")
