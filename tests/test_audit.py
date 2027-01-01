"""Synthetic cache records only. No user directory or network access."""

import hashlib
import io
import json
import os
import stat
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlencode, urlsplit

from beaconfence.audit import AuditError, _read, scan
from tests.test_acceptance import simple_entry

HOST = "https://s-cdn.anthropic.com"
BEACON = HOST + "/images/a.gif?"


def signed_entry(key, extra=4):
    """A complete v5 stream layout with v3 optional words and trailing metadata."""
    key = key.encode("ascii")
    head = struct.pack("<QIIII", 0xFCFB6D1BA7725C30, 5, len(key), 0, 0)
    body = b"HTTP/1.1 404 Not Found\0Date: Fri, 01 Jan 2027 00:00:00 GMT\0\0"
    end1 = struct.pack("<QIIII", 0xF4FA6F45970D41D8, 1, zlib.crc32(body), 0, 0)
    raw = b"HTTP/1.1 204 No Content\0dAtE: Thu, 02 Jul 2026 01:00:00 +0300\0\0"
    payload = struct.pack("<IIqq", 0x80000103, extra, 12, 34)
    if extra & 4:
        payload += struct.pack("<q", 56)
    payload += struct.pack("<I", len(raw)) + raw
    payload += bytes(-len(payload) % 4) + bytes(8)
    info = struct.pack("<I", len(payload)) + payload
    end0 = struct.pack("<QIIII", 0xF4FA6F45970D41D8, 3, zlib.crc32(info), len(info), 0)
    return head + key + body + end1 + info + hashlib.sha256(key).digest() + end0


class CacheAudit(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="PRIVATE-CACHE-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.cache = self.root / "Cache_Data"
        self.cache.mkdir()

    def write(self, *entries):
        for index, data in enumerate(entries):
            (self.cache / f"{index:016x}_0").write_bytes(data)

    def test_aggregate_schema_never_includes_input_names_values_or_hashes(self):
        shared = {
            "fc": "0123456789abcdef",
            "fa": "a30c2ca1-5493-46e1-abb5-ea78ab795f11",
            "PRIVATE-FIELD": "PRIVATE-VALUE",
        }
        first = BEACON + urlencode(dict(
            shared, t="PRIVATE-TITLE", u="https://claude.ai/chat/PRIVATE-A", ui="PRIVATE-ID"
        ))
        second = BEACON + urlencode(dict(
            shared, t="", u="https://claude.ai/scheduled/PRIVATE-B", uu="PRIVATE-OTHER"
        ))
        self.write(
            simple_entry(first),
            simple_entry(first),
            simple_entry(second, headers=b"HTTP/1.1 403 Forbidden\0\0"),
            simple_entry(HOST + "/s.js?v=1"),
            simple_entry("https://unrelated.invalid/", body=first.encode("ascii")),
        )
        report = scan(iter([self.cache]))
        self.assertEqual(report, {
            "scanned_entries": 5,
            "matched_entries": 3,
            "unique_beacons": 2,
            "with_http_2xx": 1,
            "with_title": 1,
            "with_page_url": 2,
            "with_user_id": 1,
            "chat_routes": 1,
            "scheduled_routes": 1,
            "script_entries": 1,
            "stable_hex_fields": 2,
            "skipped_entries": 0,
            "field_counts": {"6": 2},
            "response_days_utc": {"2026-07-01": 1},
        })
        self.assertNotIn("PRIVATE", json.dumps(report))
        self.assertTrue(all(type(v) is int for v in report.values() if not isinstance(v, dict)))

    def test_partitioned_keys_optional_time_crc_and_sha(self):
        self.write(
            signed_entry("1/0/" + BEACON + "x=1"),
            signed_entry("0/17/_dk_https://a.invalid https://b.invalid " + BEACON + "x=2", 2),
            signed_entry("1/0/_dk_" + BEACON + "x=3 https://unrelated.invalid/"),
        )
        report = scan([self.cache])
        self.assertEqual(report["scanned_entries"], 3)
        self.assertEqual(report["unique_beacons"], 2)
        self.assertEqual(report["with_http_2xx"], 2)
        self.assertEqual(report["response_days_utc"], {"2026-07-01": 2})
        self.assertEqual(report["skipped_entries"], 0)

    def test_repeated_url_merges_success_and_distinct_http_days_across_caches(self):
        address = BEACON + "fc=0123456789abcdef"
        failure = simple_entry(
            address, headers=b"HTTP/1.1 500 Failed\0Date: Thu, 02 Jul 2026 00:00:00 GMT\0\0"
        )
        self.write(failure, failure)
        other = self.root / "other"
        other.mkdir()
        (other / "f000000000000000_0").write_bytes(simple_entry(address))
        report = scan([self.cache, other])
        self.assertEqual(report, scan([other, self.cache]))
        self.assertEqual(report["matched_entries"], 3)
        self.assertEqual(report["unique_beacons"], 1)
        self.assertEqual(report["with_http_2xx"], 1)
        self.assertEqual(report["stable_hex_fields"], 0)
        self.assertEqual(report["response_days_utc"], {"2026-07-01": 1, "2026-07-02": 1})

    def test_stability_needs_one_consistent_value_on_every_unique_url(self):
        self.write(
            simple_entry(BEACON + "a=123456789abcdef&b=123456789abcdef0&c=0123456789abcdef&d=0"),
            simple_entry(BEACON + "a=123456789abcdef&b=123456789abcdef0&c=0123456789abcdef&d=1"),
            simple_entry(BEACON + "a=123456789abcdef&b=123456789abcdef0&b=changed&d=2"),
        )
        self.assertEqual(scan([self.cache])["stable_hex_fields"], 0)

    def test_private_urls_are_not_retained_by_the_process_wide_url_cache(self):
        self.write(simple_entry(BEACON + "t=PRIVATE-CACHE-CHECK"))
        cache_info = getattr(urlsplit, "cache_info", None)
        before = cache_info() if cache_info else None
        self.assertEqual(scan([self.cache])["with_title"], 1)
        if cache_info:
            self.assertEqual(cache_info(), before)

    def test_endpoint_is_anchored_to_https_authority_literal_path_and_query(self):
        urls = [
            "http://s-cdn.anthropic.com/images/a?x=1",
            "https://x.s-cdn.anthropic.com/images/a?x=1",
            "https://user@s-cdn.anthropic.com/images/a?x=1",
            HOST + ".invalid/images/a?x=1",
            HOST + "@invalid.test/images/a?x=1",
            HOST + ":444/images/a?x=1",
            HOST + "/images/a?",
            HOST + "/images/a#?x=1",
            HOST + "/IMAGES/a?x=1",
            HOST + "/images?x=1",
            HOST + "/imagesX/a?x=1",
            HOST + "/%69mages/a?x=1",
            HOST + "/other?redirect=" + BEACON + "t=PRIVATE",
            HOST + "/other/s.jsx",
            "https://invalid.test/s.js",
        ]
        self.write(*(simple_entry(url) for url in urls))
        report = scan([self.cache])
        self.assertEqual(report["matched_entries"], 0)
        self.assertEqual(report["script_entries"], 0)
        self.assertEqual(report["field_counts"], {})
        self.assertEqual(report["response_days_utc"], {})

    def test_script_files_are_counted_by_path_on_the_same_https_host(self):
        self.write(
            simple_entry(HOST + "/s.js"),
            simple_entry(HOST + "/scripts/s123456.js?param=x"),
            simple_entry(HOST + "/scripts/another.js"),
            simple_entry(HOST + "/other?name=script.js"),
            simple_entry(HOST + "/other.js/map"),
            simple_entry(HOST + ".invalid/scripts/s123456.js"),
            simple_entry("http://s-cdn.anthropic.com/scripts/s123456.js"),
        )
        report = scan([self.cache])
        self.assertEqual(report["script_entries"], 3)
        self.assertEqual(report["matched_entries"], 0)

    def test_route_is_a_path_not_a_query_or_prefix(self):
        self.write(
            simple_entry(BEACON + urlencode({"u": "https://claude.ai/new?next=/chat/123"})),
            simple_entry(BEACON + urlencode({"u": "https://claude.ai/scheduled-other/123"})),
            simple_entry(BEACON + "u=%2Fchat%2F123"),
            simple_entry(BEACON + "u=%2Fscheduled"),
            simple_entry(BEACON + "u=%2Fscheduled-tasks%2F1"),
            simple_entry(BEACON + "u=%2Ftasks%2F1"),
        )
        report = scan([self.cache])
        self.assertEqual(report["chat_routes"], 1)
        self.assertEqual(report["scheduled_routes"], 1)

    def test_date_requires_a_unique_parseable_date_header_and_never_uses_mtime(self):
        self.write(
            simple_entry(BEACON + "x=1", headers=b"HTTP/1.1 299 OK\0Date: PRIVATE\0\0"),
            simple_entry(BEACON + "x=2", headers=b"HTTP/1.1 300 Test\0\0"),
            simple_entry(
                BEACON + "x=3",
                headers=b"HTTP/1.1 400 Bad\0X-Date: Wed, 01 Jul 2026 12:00:00 GMT\0\0",
            ),
            simple_entry(
                BEACON + "x=4", headers=b"HTTP/1.1 404 Missing\0"
                b"Date: Fri, 03 Jul 2026 12:00:00 GMT\0Date: Wed, 01 Jul 2026 12:00:00 GMT\0\0",
            ),
        )
        report = scan([self.cache])
        self.assertEqual(report["matched_entries"], 4)
        self.assertEqual(report["with_http_2xx"], 1)
        self.assertEqual(report["response_days_utc"], {})

    def test_invalid_offsets_and_date_suffixes_are_not_normalized(self):
        self.write(
            simple_entry(
                BEACON + "x=1",
                headers=b"HTTP/1.1 200 OK\0Date: Tue, 02 Jan 2024 01:02:03 +0066\0\0",
            ),
            simple_entry(
                BEACON + "x=2",
                headers=b"HTTP/1.1 200 OK\0Date: Tue, 02 Jan 2024 01:02:03 GMT PRIVATE\0\0",
            ),
        )
        report = scan([self.cache])
        self.assertEqual(report["with_http_2xx"], 2)
        self.assertEqual(report["response_days_utc"], {})

    def test_empty_metadata_is_key_evidence_only_and_body_is_never_read(self):
        address = BEACON + "x=1"
        body = b"HTTP/1.1 200 OK\0Date: Wed, 01 Jul 2026 00:00:00 GMT\0\0"
        entry = simple_entry(address, body=body)
        start = entry.index(body)
        end = start + len(body)
        key_only = entry[:end + 24] + struct.pack("<QIIII", 0xF4FA6F45970D41D8, 0, 0, 0, 0)

        class GuardedFile(io.BytesIO):
            def read(self, size=-1):
                if size < 0 or (self.tell() < end and self.tell() + size > start):
                    raise AssertionError("unbounded read or stream 1 access")
                return super().read(size)

        self.assertEqual(_read(GuardedFile(key_only), len(key_only))[1:], (False, None))
        self.write(key_only)
        report = scan([self.cache])
        self.assertEqual(report["matched_entries"], 1)
        self.assertEqual(report["with_http_2xx"], 0)
        self.assertEqual(report["response_days_utc"], {})

    def test_damaged_lengths_footers_and_integrity_checks_are_partial(self):
        good = simple_entry(BEACON + "x=1")
        signed = signed_entry("1/0/" + BEACON + "x=2")
        info_at = good.index(b"HTTP/1.1") - 28
        bad = [
            b"",
            b"x" + good[1:],
            good[:8] + struct.pack("<I", 4) + good[12:],
            good[:12] + b"\xff" * 4 + good[16:],
            good[:-10],
            good[:-24] + bytes(24),
            good[:-8] + b"\xff" * 4 + good[-4:],
            good[:info_at - 24] + bytes(24) + good[info_at:],
            good[:info_at] + b"\xff" * 4 + good[info_at + 4:],
            good[:info_at + 4] + b"\x04" + good[info_at + 5:],
            good[:info_at + 24] + b"\xff" * 4 + good[info_at + 28:],
            signed[:-56] + bytes(32) + signed[-24:],
            signed.replace(b"204 No Content", b"200 No Content"),
        ]
        self.write(good, *bad)
        report = scan([self.cache])
        self.assertEqual(report["skipped_entries"], 13)
        self.assertEqual(report["scanned_entries"], 1)
        self.assertEqual(report["unique_beacons"], 1)

    def test_malformed_urls_and_excessive_keys_are_isolated(self):
        self.write(
            simple_entry("https://unrelated.invalid/"),
            simple_entry("https://[missing/images/?PRIVATE"),
            simple_entry("https://s-cdn.\nanthropic.com/images/a?x"),
            simple_entry(BEACON + "%zz=PRIVATE"),
            simple_entry(BEACON + "u=%FF"),
            simple_entry(BEACON + "x=" + "a" * 1_000_000),
            simple_entry(BEACON + "&".join(["a=x"] * 4096)),
        )
        report = scan([self.cache])
        self.assertEqual(report["unique_beacons"], 0)
        self.assertEqual(report["skipped_entries"], 6)
        self.assertNotIn("PRIVATE", json.dumps(report))

    def test_missing_unsupported_or_unreadable_is_not_a_zero_result(self):
        for paths in ([], [self.cache], [self.root / "PRIVATE-MISSING"]):
            with self.assertRaises(AuditError) as failure:
                scan(paths)
            self.assertNotIn("PRIVATE", str(failure.exception))
        (self.cache / "sqldb0").write_bytes(b"PRIVATE")
        with self.assertRaises(AuditError):
            scan([self.cache])
        self.write(b"truncated")
        with self.assertRaises(AuditError):
            scan([self.cache])
        self.write(simple_entry("https://unrelated.invalid/"))
        report = scan([self.cache, self.root / "PRIVATE-MISSING"])
        self.assertEqual(report["unique_beacons"], 0)
        self.assertGreaterEqual(report["skipped_entries"], 2)

    def test_links_fifo_and_subdirectories_are_never_read(self):
        self.write(simple_entry("https://unrelated.invalid/"))
        target = self.root / "target"
        target.write_bytes(simple_entry(BEACON + "x=PRIVATE"))
        nested = self.cache / "aaaaaaaaaaaaaaaa_0"
        nested.mkdir()
        (nested / "bbbbbbbbbbbbbbbb_0").write_bytes(target.read_bytes())
        if os.name != "nt":
            (self.cache / "cccccccccccccccc_0").symlink_to(target)
            os.mkfifo(self.cache / "dddddddddddddddd_0")
            alias = self.root / "alias"
            alias.symlink_to(self.cache, target_is_directory=True)
            with self.assertRaises(AuditError):
                scan([alias])
        report = scan([self.cache])
        self.assertEqual(report["scanned_entries"], 1)
        self.assertEqual(report["skipped_entries"], 1 if os.name == "nt" else 3)
        self.assertEqual(report["unique_beacons"], 0)

    def test_permission_denial_and_large_or_redirected_files_are_partial(self):
        hit = simple_entry(BEACON + "x=PRIVATE")
        self.write(simple_entry("https://unrelated.invalid/"), hit, hit, hit)
        real_stat = os.stat
        real_open = os.open

        def file_stat(path, *args, **kwargs):
            if str(path).endswith("0000000000000001_0"):
                return SimpleNamespace(st_mode=stat.S_IFREG, st_size=1 << 40, st_nlink=1)
            if str(path).endswith("0000000000000002_0"):
                return SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=0x400)
            return real_stat(path, *args, **kwargs)

        def file_open(path, *args, **kwargs):
            if str(path).endswith(("0000000000000001_0", "0000000000000002_0")):
                raise AssertionError("unsafe file opened")
            if str(path).endswith("0000000000000003_0"):
                raise PermissionError("PRIVATE-PATH")
            return real_open(path, *args, **kwargs)

        with patch("os.stat", side_effect=file_stat), patch("os.open", side_effect=file_open):
            report = scan([self.cache])
        self.assertEqual(report["skipped_entries"], 3)
        self.assertEqual(report["unique_beacons"], 0)
        self.assertNotIn("PRIVATE", json.dumps(report))

    def test_unc_cache_cannot_trigger_a_filesystem_lookup(self):
        with patch("os.open", side_effect=AssertionError("unexpected open")), patch(
            "os.scandir", side_effect=AssertionError("unexpected scandir")
        ), patch("os.lstat", side_effect=AssertionError("unexpected lstat")):
            with self.assertRaises(AuditError):
                scan([Path(r"\\server.invalid\PRIVATE\Cache_Data")])

    def test_bounded_scan_signals_uninspected_files_and_does_no_network_io(self):
        hit = simple_entry(BEACON + "x=1")
        self.write(hit, hit, hit)
        with patch("beaconfence.audit._MAX_ENTRIES", 1), patch(
            "socket.getaddrinfo", side_effect=AssertionError("DNS query")
        ), patch("socket.socket", side_effect=AssertionError("socket created")):
            report = scan([self.cache])
        self.assertEqual(report["matched_entries"], 1)
        self.assertEqual(report["scanned_entries"], 1)
        self.assertEqual(report["skipped_entries"], 2)

    def test_invalid_beacon_query_cannot_increment_script_count(self):
        self.write(
            simple_entry("https://control.invalid/"),
            simple_entry(HOST + "/images/invalid.js?t=%FF"),
        )
        report = scan([self.cache])
        self.assertEqual(report["scanned_entries"], 1)
        self.assertEqual(report["skipped_entries"], 1)
        self.assertEqual(report["script_entries"], 0)

    def test_simple_entries_that_would_hydrate_from_remote_storage_are_skipped(self):
        self.write(simple_entry("https://example.invalid/"), simple_entry(BEACON + "x=1"))
        real_stat = os.stat
        real_open = os.open
        for flag in (0x1000, 0x40000, 0x400000):
            def offline_stat(path, *args, attribute=flag, **kwargs):
                if str(path).endswith("0000000000000001_0"):
                    return SimpleNamespace(
                        st_mode=stat.S_IFREG, st_nlink=1, st_size=150, st_file_attributes=attribute,
                    )
                return real_stat(path, *args, **kwargs)

            def deny_open(path, *args, **kwargs):
                if str(path).endswith("0000000000000001_0"):
                    raise AssertionError("offline file opened")
                return real_open(path, *args, **kwargs)

            with self.subTest(flag=flag), patch("os.stat", side_effect=offline_stat), patch(
                "os.open", side_effect=deny_open
            ):
                report = scan([self.cache])
                self.assertEqual(report["scanned_entries"], 1)
                self.assertEqual(report["skipped_entries"], 1)
