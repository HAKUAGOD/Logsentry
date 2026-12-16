#!/usr/bin/python3 -I
"""Create the separately authenticated, platform-specific bootstrap archive."""
import gzip
import io
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import bundle as b


def build(dest, platform, verifier, broker):
    b.require(platform in b.PLATFORMS)
    scripts = ("install.sh", "quick-install.sh", "bootstrap-update.sh", "switch.py", "entry.py", "bundle.py")
    sources = [ROOT/"scripts"/name for name in scripts]
    for directory in ("config", "prompts", "systemd"):
        sources.extend(sorted((ROOT/directory).glob("*")))
    with gzip.GzipFile(filename=str(dest), mode="wb", mtime=0) as stream, \
            tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        def add(name, data, mode):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), mode
            tar.addfile(info, io.BytesIO(data))
        add("build/platform", platform.encode(), 0o644)
        for name, path in (("ls-switch", verifier), ("logsentry-control-broker", broker)):
            data = Path(path).read_bytes()
            b.require(data.startswith(b"\x7fELF"))
            add("build/" + name, data, 0o755)
        for path in sources:
            b.require(path.is_file() and not path.is_symlink())
            add(path.relative_to(ROOT).as_posix(), path.read_bytes().replace(b"\r\n", b"\n"), 0o644)


if __name__ == "__main__":
    build(*sys.argv[1:])
