"""Build byte-reproducible, explicitly allowlisted release assets."""

import hashlib
import io
import sys
import zipfile
from pathlib import Path

from beaconfence import __version__
from beaconfence.cli import main

ROOT = Path(__file__).resolve().parent.parent
CLI_FILES = ("__init__.py", "__main__.py", "audit.py", "cli.py", "hosts.py", "profiles.py", "sqlcache.py")
BROWSER_FILES = (
    "manifest.json", "rules.json", "popup.html", "popup.css",
    "icons/16.png", "icons/32.png", "icons/48.png", "icons/128.png",
)
ENTRY = b"from beaconfence.cli import main\nraise SystemExit(main())\n"


def archive(files, entry=None):
    buf = io.BytesIO()

    def member(name):
        info = zipfile.ZipInfo(name)
        info.create_system = 3
        info.external_attr = 0o100644 << 16
        return info

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as package:
        if entry is not None:
            package.writestr(member("__main__.py"), entry)
        for name, source in sorted({**files, "LICENSE": ROOT / "LICENSE"}.items()):
            if (source.is_symlink() or not source.is_file() or source.stat().st_nlink != 1
                    or ROOT not in source.resolve().parents):
                raise ValueError("Invalid release input")
            package.writestr(member(name), source.read_bytes())
    return buf.getvalue()


def rule_bytes(name):
    from contextlib import redirect_stdout

    output = io.StringIO()
    with redirect_stdout(output):
        if main(["rules", name]):
            raise RuntimeError("Cannot generate static rules")
    return output.getvalue().encode("ascii")


def build(destination: Path):
    cli = {f"beaconfence/{name}": ROOT / "beaconfence" / name for name in CLI_FILES}
    browser = {name: ROOT / "extension" / name for name in BROWSER_FILES}
    outputs = {
        "beaconfence.pyz": archive(cli, ENTRY),
        "beaconfence-browser.zip": archive(browser),
        "beaconfence-hosts.txt": rule_bytes("hosts"),
        "beaconfence-dnsmasq.conf": rule_bytes("dnsmasq"),
    }
    checks = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                     for name, data in sorted(outputs.items()))
    outputs["SHA256SUMS"] = checks.encode("ascii")
    destination.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink() or any(p.name not in outputs for p in destination.iterdir()):
        raise ValueError("Refusing an unexpected release directory")
    for name, data in outputs.items():
        target = destination / name
        if target.is_symlink() or (target.exists() and target.stat().st_nlink != 1):
            raise ValueError("Refusing a linked release destination")
        target.write_bytes(data)


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit("Usage: python3 -m tools.build")
    build(ROOT / "dist")
    print(f"Built BeaconFence {__version__} in dist/")
