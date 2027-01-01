"""Offline checks of the packaged rules and popup. No browser or network access."""

import json
import re
import struct
import unittest
from html.parser import HTMLParser
from pathlib import Path

EXTENSION = Path(__file__).resolve().parents[1] / "extension"


def read_json(name):
    return json.loads((EXTENSION / name).read_text(encoding="utf-8"))


class BlockRules(unittest.TestCase):
    def setUp(self):
        self.rules = read_json("rules.json")
        self.assertEqual(len(self.rules), 2)

    def patterns(self):
        # Exercise the ASCII subset common to Python and the browser regex engines.
        for rule in self.rules:
            condition = rule["condition"]
            flags = re.ASCII
            if not condition["isUrlFilterCaseSensitive"]:
                flags |= re.IGNORECASE
            yield rule["id"], re.compile(condition["regexFilter"], flags)

    def test_all_request_types_from_any_site(self):
        # In Chrome and Firefox the default includes script, image, ping, XHR,
        # sub_frame, WebSocket and browser-specific types, but skips main_frame.
        self.assertEqual(len({rule["id"] for rule in self.rules}), 2)
        explicit_types = []
        for rule in self.rules:
            self.assertGreaterEqual(rule["id"], 1)
            self.assertEqual(rule["action"], {"type": "block"})
            condition = rule["condition"]
            # No domainType, initiator, method or other limits on either rule.
            self.assertEqual(
                set(condition) - {"resourceTypes"}, {"regexFilter", "isUrlFilterCaseSensitive"}
            )
            self.assertIs(condition["isUrlFilterCaseSensitive"], False)
            self.assertTrue(condition["regexFilter"].isascii())
            if "resourceTypes" in condition:
                explicit_types.append(condition["resourceTypes"])
        self.assertEqual(explicit_types, [["main_frame"]])

    def test_exact_destination_on_every_path(self):
        for rule_id, pattern in self.patterns():
            for url in (
                "https://s-cdn.anthropic.com",
                "http://s-cdn.anthropic.com/",
                "https://s-cdn.anthropic.com/s.js",
                "https://s-cdn.anthropic.com:8443/images/test.gif?sample=1",
                "https://S-CDN.AnThRoPiC.COM./any/path",
                "https://s-cdn.anthropic.com?query",
                "https://s-cdn.anthropic.com#fragment",
                "https://example.test@s-cdn.anthropic.com./",
                "ws://s-cdn.anthropic.com:8080/socket",
                "wss://S-CDN.ANTHROPIC.COM.:9443/stream",
            ):
                with self.subTest(rule=rule_id, url=url):
                    self.assertRegex(url, pattern)

    def test_neighbours_lookalikes_and_embedded_names_are_unaffected(self):
        for rule_id, pattern in self.patterns():
            for url in (
                "https://anthropic.com/",
                "https://api.anthropic.com/",
                "https://sub.s-cdn.anthropic.com/",
                "https://s-cdn.anthropic.com.example.test/",
                "https://s-cdn.anthropic.com../",
                "https://s-cdn.anthropic.company/",
                "https://xs-cdn.anthropic.com/",
                "https://s-cdnXanthropic.com/",
                "https://s-cdn.anthropicXcom/",
                "https://s-cdn.anthropic.com@example.test/",
                "https://s-cdn.anthropic.com:443@example.test/",
                "https://example.test/https://s-cdn.anthropic.com/",
                "https://example.test/?next=https://s-cdn.anthropic.com/",
                "https://example.test/@s-cdn.anthropic.com/",
                "https://example.test?@s-cdn.anthropic.com/",
                "https://example.test#@s-cdn.anthropic.com/",
                r"https://example.test\@s-cdn.anthropic.com/",
                "wss://sub.s-cdn.anthropic.com.:9443/socket",
            ):
                with self.subTest(rule=rule_id, url=url):
                    self.assertNotRegex(url, pattern)


class Popup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


class ExtensionPackage(unittest.TestCase):
    def test_only_static_blocking_permission(self):
        manifest = read_json("manifest.json")
        self.assertEqual(manifest["manifest_version"], 3)
        self.assertEqual(manifest["name"], "BeaconFence")
        self.assertEqual(manifest["version"], "0.1.0")
        self.assertEqual(manifest["permissions"], ["declarativeNetRequest"])
        for key in (
            "background", "content_scripts", "host_permissions", "optional_permissions",
            "optional_host_permissions", "web_accessible_resources", "externally_connectable",
        ):
            self.assertNotIn(key, manifest)
        resources = manifest["declarative_net_request"]["rule_resources"]
        self.assertEqual(len(resources), 1)
        self.assertIs(resources[0]["enabled"], True)
        self.assertEqual(resources[0]["path"], "rules.json")
        self.assertEqual(manifest["action"]["default_popup"], "popup.html")
        scripts = {".js", ".mjs", ".cjs", ".wasm"}
        self.assertFalse(any(path.suffix.lower() in scripts for path in EXTENSION.rglob("*")))

    def test_popup_explains_scope_and_rollback_without_remote_resources(self):
        popup = Popup()
        popup.feed((EXTENSION / "popup.html").read_text(encoding="utf-8"))
        popup.close()
        self.assertIn(("html", {"lang": "en"}), popup.tags)
        sources = []
        policies = []
        for tag, attrs in popup.tags:
            self.assertNotIn(tag, {"script", "iframe", "object", "embed", "form", "style"})
            self.assertFalse(any(key.startswith("on") for key in attrs))
            if tag == "img":
                self.assertEqual(attrs["alt"], "")
            if tag == "meta" and "http-equiv" in attrs:
                self.assertEqual(attrs["http-equiv"].lower(), "content-security-policy")
                policies.extend(item.strip() for item in attrs["content"].split(";"))
            for key in ("src", "href", "srcset"):
                if key in attrs:
                    sources.append((tag, attrs[key]))
        self.assertIn("default-src 'none'", policies)
        self.assertCountEqual(sources, [("link", "popup.css"), ("img", "icons/128.png")])
        css = (EXTENSION / "popup.css").read_text(encoding="utf-8")
        self.assertNotRegex(css.lower(), r"@import|url\s*\(")
        copy = " ".join("".join(popup.text).lower().split())
        for phrase in ("s-cdn.anthropic.com", "this browser profile only", "extensions", "turn off"):
            self.assertIn(phrase, copy)

    def test_manifest_points_to_local_pngs_at_declared_sizes(self):
        manifest = read_json("manifest.json")
        self.assertEqual(set(manifest["icons"]), {"16", "32", "48", "128"})
        for size, path in manifest["icons"].items():
            with self.subTest(size=size):
                self.assertEqual(path, f"icons/{size}.png")
                png = (EXTENSION / path).read_bytes()
                self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
                self.assertEqual(struct.unpack_from(">II", png, 16), (int(size), int(size)))
        for size, path in manifest["action"]["default_icon"].items():
            self.assertEqual(path, manifest["icons"][size])
