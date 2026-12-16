#!/usr/bin/python3 -I
"""Protected runner only. No artifact is unpacked or executed here."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import bundle as b
from bundle import require


def gh(*args):
    return subprocess.check_output(["gh", *args])


def assets(r, path):
    result = {"release.json": b.digest(path.read_bytes())}
    for platform, pkg in r["platforms"].items():
        proof = path.parent / (platform + ".proof.json")
        sbom = path.parent / (platform + ".sbom.json")
        result[proof.name] = b.digest(proof.read_bytes())
        require(result[proof.name] == pkg["evidence_sha256"])
        result[sbom.name] = b.digest(sbom.read_bytes())
        details = b.decode(proof.read_bytes())
        require(result[sbom.name] == details["sbom"])
        result[f"bootstrap-{b.build_id(r)}-{platform}.tar.gz"] = details["bootstrap"]
        result[pkg["asset"]] = pkg["sha256"]
    for name, sha in result.items():
        p = path.parent / name
        require(p.is_file() and not p.is_symlink() and b.digest(p.read_bytes()) == sha)
    return result


def upload(r, path):
    names = assets(r, path)
    tag = "build-" + b.build_id(r)[1:] + "-" + r["sha"]
    release = ["--repo", b.REPO]
    view = ["release", "view", tag, *release, "--json", "isDraft,isPrerelease,assets,targetCommitish"]
    if subprocess.run(["gh", *view], stdout=subprocess.DEVNULL).returncode != 0:
        gh("release", "create", tag, *release, "--target", r["sha"], "--draft", "--prerelease",
           "--title", tag, "--notes", "Candidate " + names["release.json"] +
           "\n\nPrebuilt installers require independently verified bootstrap and TUF root fingerprints. "
           "This prerelease does not authorize installation or stable promotion.")
    info = b.decode(gh(*view))
    require(info["isPrerelease"] and info["targetCommitish"] == r["sha"])
    listed = {v["name"] for v in info["assets"]}
    require(listed <= names.keys())
    with tempfile.TemporaryDirectory() as tmp:
        for name, sha in names.items():
            if name not in listed:
                require(info["isDraft"])
                gh("release", "upload", tag, *release, str(path.parent / name))
            gh("release", "download", tag, *release, "--pattern", name, "--dir", tmp)
            require(b.digest((Path(tmp)/name).read_bytes()) == sha, "conflicting release asset")
    if info["isDraft"]:
        gh("release", "edit", tag, *release, "--draft=false", "--prerelease")
    info = b.decode(gh(*view))
    published = b.decode(gh("api", f"repos/{b.REPO}/releases/tags/{tag}"))
    require(not info["isDraft"] and published["immutable"], "enable immutable releases")
    ref = b.decode(gh("api", f"repos/{b.REPO}/git/ref/tags/{tag}"))["object"]
    require(ref["type"] == "commit" and ref["sha"] == r["sha"])
    for name, sha in names.items():
        url = f"https://github.com/{b.REPO}/releases/download/{tag}/{name}"
        with urllib.request.urlopen(url, timeout=90) as response:
            require(hashlib.sha256(response.read((64 << 20)+1)).hexdigest() == sha)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def candidate(r, path):
    # The protected signer owns the delegated key and publishes versioned TUF metadata.
    origin = os.environ["SIGNER_ORIGIN"]
    parsed = urllib.parse.urlsplit(origin)
    require(parsed.scheme == "https" and parsed.hostname and parsed.netloc == parsed.hostname and not parsed.path
            and not parsed.query and not parsed.fragment)
    client = urllib.request.build_opener(NoRedirect)
    url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=" + urllib.parse.quote(origin, safe="")
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
    with client.open(request, timeout=15) as response:
        token = b.decode(response.read())["value"]
    raw = path.read_bytes()
    request = urllib.request.Request(origin + "/v1/candidate", data=raw,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with client.open(request, timeout=60) as response:
        result = b.decode(response.read(4096))
    require(result["path"] == b.candidate(r)+".json" and result["sha256"] == b.digest(raw)
            and b.number(result["selection"]), "candidate signer did not confirm the manifest")


if __name__ == "__main__":
    action, manifest, head = sys.argv[1:]
    require(os.environ["GITHUB_REPOSITORY"] == b.REPO and os.environ["GITHUB_REF"] == "refs/heads/main")
    path = Path(manifest)
    release = b.decode(path.read_bytes())
    b.validate(release)
    job = b.decode(head)
    require(all(release[k] == job[k] for k in ("sha", "build_seq", "recipe", "upgrade_from")))
    {"upload": upload, "candidate": candidate}[action](release, path)
