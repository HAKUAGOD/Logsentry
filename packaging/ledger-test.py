"""No network: exercise the real ledger script against a disposable bare remote."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

SCRIPT = Path(__file__).resolve().with_name("ledger.sh")
REF = "refs/heads/release-ledger"


def check(root):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, text=True).strip()

    git("init", "--quiet", "--bare", "remote.git")
    git("init", "--quiet", "client")
    root = root / "client"
    git("remote", "add", "origin", "../remote.git")

    def head():
        return git("ls-remote", "--refs", "origin", REF).partition("\t")[0]

    def apply(action, parent, data, *, owner="37", recipe=1, reject=False):
        previous = head()
        envfile = root / "env"
        envfile.write_text("")
        (root / "ledger.db").write_bytes(data)
        bundle = json.dumps(dict(build_seq=1, recipe=recipe, sha="a" * 40, upgrade_from=[]))
        env = dict(os.environ, GITHUB_REPOSITORY="HAKUAGOD/Logsentry", GITHUB_REF="refs/heads/main",
                   GITHUB_RUN_ID=owner, GITHUB_ENV=str(envfile), BUNDLE=bundle, PARENT=parent)
        result = subprocess.run(["bash", str(SCRIPT), action], env=env, cwd=root, capture_output=True)
        after = head()
        if reject:
            assert result.returncode and previous == after and not envfile.read_text()
        else:
            assert not result.returncode and after, result.stderr
            assert envfile.read_text().splitlines() == ["PARENT=" + after]
        return after

    reserved = apply("reserve", "", b"lease")
    assert apply("reserve", "", b"lease") == reserved
    apply("reserve", "", b"lease", owner="38", reject=True)
    apply("reserve", "", b"lease", recipe=2, reject=True)
    apply("reserve", "", b"different", reject=True)
    apply("publish", reserved, b"published", owner="38", reject=True)
    apply("publish", reserved, b"published", recipe=2, reject=True)
    done = apply("publish", reserved, b"published")
    assert git("show", "-s", "--format=%P", done) == reserved
    apply("reserve", "", b"lease", reject=True)
    apply("publish", reserved, b"stale", reject=True)
    second = apply("reserve", done, b"new", owner="38", recipe=2)
    assert apply("reserve", done, b"new", owner="38", recipe=2) == second
    apply("reserve", "", b"new", owner="38", recipe=2, reject=True)
    print("Release ledger: exact retry, owner/build/content/parent conflicts and publication verified")


with tempfile.TemporaryDirectory() as tmp:
    check(Path(tmp))
