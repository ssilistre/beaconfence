"""Release archives have explicit contents and no dependency on checkout state."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from tools.build import archive, build


class Distribution(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.out = self.root / "release"
        build(self.out)

    def test_release_assets_are_exact_and_reproducible(self):
        second = self.root / "second"
        build(second)
        checksums = (self.out / "SHA256SUMS").read_text(encoding="ascii").splitlines()
        self.assertEqual(len(checksums), 4)
        self.assertEqual({path.name for path in self.out.iterdir()}, {
            "beaconfence.pyz", "beaconfence-browser.zip", "beaconfence-hosts.txt",
            "beaconfence-dnsmasq.conf", "SHA256SUMS",
        })
        for line in checksums:
            digest, name = line.split("  ")
            data = (self.out / name).read_bytes()
            self.assertEqual(digest, hashlib.sha256(data).hexdigest())
            self.assertEqual(data, (second / name).read_bytes())

    def test_zipapp_has_only_runtime_files_and_works_outside_checkout(self):
        archive = self.out / "beaconfence.pyz"
        with zipfile.ZipFile(archive) as package:
            self.assertEqual(set(package.namelist()), {
                "__main__.py", "LICENSE", "beaconfence/__main__.py", "beaconfence/__init__.py",
                "beaconfence/cli.py", "beaconfence/audit.py", "beaconfence/hosts.py",
                "beaconfence/profiles.py", "beaconfence/sqlcache.py",
            })
        (self.root / "socket.py").write_text("raise AssertionError", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-I", "-S", str(archive), "rules", "hosts"],
            cwd=self.root, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.encode("ascii"), (self.out / "beaconfence-hosts.txt").read_bytes())

    def test_browser_package_contains_no_code_or_unlisted_assets(self):
        with zipfile.ZipFile(self.out / "beaconfence-browser.zip") as package:
            self.assertEqual(set(package.namelist()), {
                "manifest.json", "popup.html", "popup.css", "rules.json", "LICENSE",
                "icons/16.png", "icons/32.png", "icons/48.png", "icons/128.png",
            })
            manifest = json.loads(package.read("manifest.json"))
            self.assertEqual(manifest["permissions"], ["declarativeNetRequest"])
            for name in package.namelist():
                if name != "LICENSE":
                    self.assertEqual(package.read(name), (Path("extension") / name).read_bytes())

    def test_build_refuses_linked_outputs_and_surplus_files(self):
        other = self.root / "unrelated"
        other.write_bytes(b"must survive")
        linked = self.out / "SHA256SUMS"
        linked.unlink()
        os.link(other, linked)
        with self.assertRaises(ValueError):
            build(self.out)
        self.assertEqual(other.read_bytes(), b"must survive")
        linked.unlink()
        (self.out / "stray.log").write_bytes(b"must not ship")
        with self.assertRaises(ValueError):
            build(self.out)
        self.assertEqual((self.out / "stray.log").read_bytes(), b"must not ship")

    def test_identical_archive_file_metadata_on_windows_and_unix(self):
        for asset in ("beaconfence.pyz", "beaconfence-browser.zip"):
            with zipfile.ZipFile(self.out / asset) as package:
                for entry in package.infolist():
                    self.assertEqual(entry.create_system, 3)
                    self.assertEqual(entry.external_attr >> 16, 0o100644)
                    self.assertEqual(entry.date_time, (1980, 1, 1, 0, 0, 0))

    def test_does_not_package_an_input_linked_to_an_unrelated_file(self):
        # This uses an isolated synthetic source tree containing two hard links.
        source = self.root / "innocent.py"
        other = self.root / "unrelated.data"
        other.write_bytes(b"PRIVATE")
        (self.root / "LICENSE").write_bytes(b"synthetic")
        os.link(other, source)
        with patch("tools.build.ROOT", self.root), self.assertRaises(ValueError):
            archive({"innocent.py": source})
        self.assertEqual(other.read_bytes(), b"PRIVATE")
