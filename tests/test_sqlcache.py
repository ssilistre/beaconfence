"""Fabricated Chromium SQL shards. No desktop profile is needed."""

import json
import struct
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from beaconfence.audit import scan

try:
    import sqlite3
except ImportError:
    sqlite3 = None


def response():
    raw = b"HTTP/1.1 204 No Content\0Date: Sat, 03 Oct 2026 18:20:21 GMT\0\0"
    payload = struct.pack("<IIqqqI", 0x80000003, 4, 1, 2, 3, len(raw)) + raw
    payload += bytes(-len(payload) % 4)
    return struct.pack("<I", len(payload)) + payload


# Signed, fixed test vectors for CRC32(head || network-order key hash).
URL = "https://s-cdn.anthropic.com/images/sql.gif?t=PRIVATE-SQL&ui=PRIVATE-ID"
HIT = ("1/0/" + URL, response(), -1122498159, -1246270151, 0)
OTHER = ("1/0/https://example.invalid/ordinary", response(), -1096041772, -1455109382, 0)
SCRIPT = ("1/0/https://s-cdn.anthropic.com/scripts/sqa.js", response(), -959034427, 1022445956, 0)
KEY_ONLY = (
    "1/0/https://s-cdn.anthropic.com/images/other?u=%2Fscheduled", None, 805156014, -707893852, 0
)


def shard(path, rows):
    with closing(sqlite3.connect(path)) as db:
        db.execute(
            "CREATE TABLE resources ("
            "res_id INTEGER PRIMARY KEY AUTOINCREMENT, last_used INTEGER NOT NULL,"
            "hints INTEGER NOT NULL, body_end INTEGER NOT NULL, bytes_usage INTEGER NOT NULL,"
            "doomed INTEGER NOT NULL, check_sum INTEGER NOT NULL, cache_key_hash INTEGER NOT NULL,"
            "cache_key TEXT NOT NULL, head BLOB)"
        )
        db.executemany(
            "INSERT INTO resources(cache_key, head, cache_key_hash, check_sum, doomed,"
            "last_used, hints, body_end, bytes_usage) VALUES(?, ?, ?, ?, ?, 0, 0, 0, 2048)",
            rows,
        )
        db.execute("CREATE TABLE blobs(blob BLOB)")
        db.execute("INSERT INTO blobs VALUES(?)", (b"1/0/" + URL.encode() + b"&body=PRIVATE",))
        db.commit()


if sqlite3 and hasattr(sqlite3.Connection, "setlimit"):
    class SqlCache(unittest.TestCase):
        def setUp(self):
            temp = tempfile.TemporaryDirectory(prefix="PRIVATE-SQL-")
            self.addCleanup(temp.cleanup)
            self.cache = Path(temp.name).resolve()
            self.db = self.cache / "sqldb0"

        def test_live_metadata_only_without_side_effects(self):
            shard(self.db, [HIT, OTHER, SCRIPT, (*HIT[:-1], 1)])
            before = self.db.read_bytes()
            report = scan([self.cache])
            self.assertEqual(report["scanned_entries"], 3)
            self.assertEqual(report["matched_entries"], 1)
            self.assertEqual(report["unique_beacons"], 1)
            self.assertEqual(report["script_entries"], 1)
            self.assertEqual(report["with_title"], 1)
            self.assertEqual(report["with_user_id"], 1)
            self.assertEqual(report["with_http_2xx"], 1)
            self.assertEqual(report["response_days_utc"], {"2026-10-03": 1})
            self.assertEqual(report["skipped_entries"], 0)
            self.assertNotIn("PRIVATE", json.dumps(report))
            self.assertEqual(self.db.read_bytes(), before)
            self.assertEqual(list(self.cache.iterdir()), [self.db])
