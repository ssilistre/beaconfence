"""Public privacy and safety contract. All inputs are fabricated."""

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlencode


def simple_entry(url, body=b"", headers=b"HTTP/1.1 200 OK\0Date: Wed, 01 Jul 2026 12:00:00 GMT\0\0"):
    """Minimal synthetic Chromium Simple v5 entry with HTTP response info v3."""
    key = b"1/0/" + url.encode("ascii")
    header = struct.pack("<QIIII", 0xFCFB6D1BA7725C30, 5, len(key), 0, 0)
    footer = struct.pack("<QIIII", 0xF4FA6F45970D41D8, 0, 0, 0, 0)
    payload = struct.pack("<IqqI", 3, 0, 0, len(headers)) + headers
    payload += bytes(-len(payload) % 4)
    info = struct.pack("<I", len(payload)) + payload
    end = struct.pack("<QIIII", 0xF4FA6F45970D41D8, 0, 0, len(info), 0)
    return header + key + body + footer + info + end


def invoke(*args):
    return subprocess.run(
        [sys.executable, "-B", "-m", "beaconfence", *args],
        text=True, capture_output=True, timeout=20, encoding="utf-8",
    )


class PrivacyContract(unittest.TestCase):
    def test_audit_distinguishes_unique_beacons_from_files_and_never_prints_values(self):
        with tempfile.TemporaryDirectory(prefix="PRIVATE-PATH-") as directory:
            cache = Path(directory)
            url = "https://s-cdn.anthropic.com/images/x.gif?" + urlencode({
                "t": "PRIVATE-TITLE", "u": "https://claude.ai/chat/PRIVATE-CHAT",
                "ui": "PRIVATE-ID", "fc": "18ab1234d00d5678", "ua": "PRIVATE-UA",
            })
            hit = simple_entry(url)
            files = [
                hit, hit, simple_entry("https://example.org", body=url.encode()),
                simple_entry("https://s-cdn.anthropic.com.invalid/images/ghost?x=1"),
                simple_entry("https://s-cdn.anthropic.com/s.js"),
            ]
            for index, contents in enumerate(files):
                (cache / f"{index:016x}_0").write_bytes(contents)
            result = invoke("audit", "--cache", directory, "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("PRIVATE-", result.stdout + result.stderr)
            self.assertNotIn("18ab1234d00d5678", result.stdout + result.stderr)
            self.assertNotIn("https://", result.stdout + result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["matched_entries"], 2)
            self.assertEqual(report["unique_beacons"], 1)
            self.assertEqual(report["with_http_2xx"], 1)
            self.assertEqual(report["field_counts"], {"5": 1})
            self.assertEqual(report["response_days_utc"], {"2026-07-01": 1})
            self.assertEqual(report["with_title"], 1)
            self.assertEqual(report["with_page_url"], 1)
            self.assertEqual(report["chat_routes"], 1)
            self.assertEqual(report["script_entries"], 1)
            self.assertEqual(len(list(cache.iterdir())), 5)
            self.assertEqual((cache / "0000000000000000_0").read_bytes(), hit)
            count = invoke("audit", "--cache", directory, "--count")
            self.assertEqual((count.returncode, count.stdout.strip()), (0, "1"))

    def test_absent_cache_is_not_a_zero_finding(self):
        with tempfile.TemporaryDirectory() as directory:
            result = invoke("audit", "--cache", str(Path(directory) / "PRIVATE-MISSING"), "--count")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("PRIVATE-MISSING", result.stderr)

    def test_desktop_block_is_opt_in_reversible_and_preserves_unrelated_bytes(self):
        from beaconfence.hosts import update

        original = b"# cust\xf6m\r\n127.0.0.1 localhost\r\n192.0.2.4 work.test"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "hosts"
            path.write_bytes(original)
            update(path, enable=True)
            self.assertEqual(path.read_bytes(), original)
            update(path, enable=True, apply=True)
            protected = path.read_bytes()
            self.assertTrue(protected.startswith(original))
            self.assertIn(b"0.0.0.0 s-cdn.anthropic.com\r\n", protected)
            self.assertIn(b":: s-cdn.anthropic.com\r\n", protected)
            self.assertNotIn(b"api.anthropic.com", protected)
            update(path, enable=True, apply=True)
            self.assertEqual(path.read_bytes(), protected)
            update(path, enable=False, apply=True)
            update(path, enable=False, apply=True)
            self.assertEqual(path.read_bytes(), original)

    def test_conflicting_host_mapping_is_left_untouched(self):
        from beaconfence.hosts import HostsError, update

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "hosts"
            original = b"192.0.2.3 internal s-cdn.anthropic.com\n"
            path.write_bytes(original)
            with self.assertRaises(HostsError):
                update(path, enable=True, apply=True)
            self.assertEqual(path.read_bytes(), original)

    def test_macos_windows_and_linux_discovery_includes_desktop_profiles(self):
        from beaconfence.profiles import candidates

        home = Path.home()
        mac = home / "Library" / "Application Support" / "Claude" / "Cache" / "Cache_Data"
        self.assertIn(mac, list(candidates("darwin", home, {})))
        linux = home / ".config" / "Claude" / "Cache" / "Cache_Data"
        self.assertIn(linux, list(candidates("linux", home, {})))
        env = {"APPDATA": str(home / "Roaming"), "LOCALAPPDATA": str(home / "Local")}
        windows = list(candidates("win32", home, env))
        self.assertIn(home / "Roaming" / "Claude" / "Cache" / "Cache_Data", windows)
        store = home / "Local" / "Claude-Data" / "claude_pzs8sxrjxfjjc" / "Cache" / "Cache_Data"
        self.assertIn(store, windows)

    def test_browser_uses_static_block_rules_without_reading_pages(self):
        directory = Path("extension")
        manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["manifest_version"], 3)
        self.assertEqual(manifest["permissions"], ["declarativeNetRequest"])
        for key in ("host_permissions", "content_scripts", "background", "optional_permissions"):
            self.assertNotIn(key, manifest)
        resources = manifest["declarative_net_request"]["rule_resources"]
        self.assertEqual(len(resources), 1)
        self.assertIs(resources[0]["enabled"], True)
        rules = json.loads((directory / resources[0]["path"]).read_text(encoding="utf-8"))
        self.assertGreater(len(rules), 0)
        for rule in rules:
            self.assertEqual(rule["action"], {"type": "block"})
        self.assertIn("s-cdn", json.dumps(rules))


if __name__ == "__main__":
    unittest.main()
