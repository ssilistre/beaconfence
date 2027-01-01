"""Fabricated Chromium SQL shards. No desktop profile is needed."""

import ctypes
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from beaconfence import sqlcache
from beaconfence.audit import AuditError, scan
from tests.test_acceptance import simple_entry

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


class OptionalSqlite(unittest.TestCase):
    def test_no_sqlite_or_no_limits_preserves_simple_support(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory).resolve()
            (cache / "sqldb0").write_bytes(b"PRIVATE-NOT-SQL")
            (cache / "0000000000000000_0").write_bytes(simple_entry(URL))
            for unavailable in (None, SimpleNamespace(Connection=object)):
                with patch.object(sqlcache, "sqlite3", unavailable):
                    report = scan([cache])
                self.assertEqual(report["scanned_entries"], 1)
                self.assertEqual(report["unique_beacons"], 1)
                self.assertEqual(report["skipped_entries"], 1)

    def test_windows_read_guard_opens_existing_file_without_sharing_writes_or_deletes(self):
        reader = Mock(return_value=123)
        kernel = SimpleNamespace(CreateFileW=reader)
        crt = SimpleNamespace(open_osfhandle=Mock(return_value=42))
        path = Path("sqldb0")
        with patch.object(ctypes, "WinDLL", return_value=kernel, create=True), patch.dict(
            sys.modules, {"msvcrt": crt}
        ), patch.object(os, "O_BINARY", 0x8000, create=True):
            self.assertEqual(sqlcache._windows_reader(path), 42)
            self.assertEqual(reader.call_args.args, ("sqldb0", 0x80000000, 1, None, 3, 0x00200000, None))
            reader.return_value = ctypes.c_void_p(-1).value
            with self.assertRaises(OSError):
                sqlcache._windows_reader(path)

    def test_offline_cloud_files_and_reparse_points_are_not_local_shards(self):
        for attributes in (0x400, 0x1000):
            info = SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=attributes, st_nlink=1)
            with self.assertRaises(ValueError):
                sqlcache._state(info)

    def test_known_chromium_persistent_hash_vectors(self):
        # Literal vectors from Chromium base/hash/hash_unittest.cc.
        for text, expected in (
            (b"hello wo", 2394271580),
            (b"hello wor", 2806845956),
            (b"hello worl", 2484860346),
            (b"hello world", 2794219650),
        ):
            self.assertEqual(sqlcache._persistent_hash(text), expected)


if sqlite3 and hasattr(sqlite3.Connection, "setlimit"):
    class SqlCache(unittest.TestCase):
        def setUp(self):
            temp = tempfile.TemporaryDirectory(prefix="PRIVATE-SQL-")
            self.addCleanup(temp.cleanup)
            self.cache = Path(temp.name).resolve()
            self.db = self.cache / "sqldb0"

        def test_live_metadata_only_without_side_effects(self):
            shard(self.db, [HIT, OTHER, SCRIPT, (*HIT[:-1], 1)])
            before = self.db.stat()
            original = self.db.read_bytes()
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
            self.assertEqual(self.db.stat().st_mtime_ns, before.st_mtime_ns)
            self.assertEqual(self.db.stat().st_size, before.st_size)
            self.assertEqual(self.db.read_bytes(), original)
            self.assertEqual(list(self.cache.iterdir()), [self.db])

        def test_sql_and_simple_share_unique_urls_and_response_days(self):
            shard(self.db, [HIT, KEY_ONLY])
            shard(self.cache / "sqldb23", [HIT])
            (self.cache / "2222222222222222_0").write_bytes(simple_entry(URL))
            report = scan([self.cache])
            self.assertEqual(report["scanned_entries"], 4)
            self.assertEqual(report["matched_entries"], 4)
            self.assertEqual(report["unique_beacons"], 2)
            self.assertEqual(report["with_http_2xx"], 1)
            self.assertEqual(report["scheduled_routes"], 1)
            self.assertEqual(report["field_counts"], {"1": 1, "2": 1})
            self.assertEqual(report["response_days_utc"], {"2026-07-01": 1, "2026-10-03": 1})

        def test_corrupt_checksums_keys_and_metadata_leave_only_good_records(self):
            shard(self.db, [
                HIT,
                (HIT[0] + "&misleading=1", *HIT[1:]),
                (HIT[0], HIT[1], 1, HIT[3], 0),
                (HIT[0], HIT[1], HIT[2], 0, 0),
                (HIT[0], b"PRIVATE", *HIT[2:]),
                (HIT[0], b"PRIVATE", HIT[2], 20441761, 0),  # valid CRC, malformed HTTP pickle
                (HIT[0], HIT[1], 1 << 50, HIT[3], 0),
                (HIT[0], "PRIVATE", *HIT[2:]),
                (HIT[0].encode(), *HIT[1:]),
                ("a" * 70000, *HIT[1:]),
                (HIT[0], bytes(1_050_000), *HIT[2:]),
            ])
            report = scan([self.cache])
            self.assertEqual(report["scanned_entries"], 1)
            self.assertEqual(report["matched_entries"], 1)
            self.assertEqual(report["skipped_entries"], 10)

        def test_oversized_blob_and_invalid_text_do_not_poison_the_whole_shard(self):
            shard(self.db, [HIT, (HIT[0], bytes(1_300_000), *HIT[2:]), OTHER, SCRIPT])
            with closing(sqlite3.connect(self.db)) as db:
                db.execute("UPDATE resources SET cache_key=CAST(x'FF' AS TEXT) WHERE res_id=4")
                db.commit()
            report = scan([self.cache])
            self.assertEqual(report["scanned_entries"], 2)
            self.assertEqual(report["matched_entries"], 1)
            self.assertEqual(report["skipped_entries"], 2)

        def test_shared_cache_columns_are_supported_without_fetching_body_data(self):
            shard(self.db, [HIT])
            with closing(sqlite3.connect(self.db)) as db:
                db.execute("ALTER TABLE resources ADD COLUMN shared_cache_db_id INTEGER")
                db.execute("ALTER TABLE resources ADD COLUMN shared_cache_row_id INTEGER")
                db.execute("CREATE INDEX live ON resources(last_used) WHERE doomed=0")
                db.commit()
            report = scan([self.cache])
            self.assertEqual(report["matched_entries"], 1)
            self.assertEqual(report["skipped_entries"], 0)

        def test_wrong_schema_view_derived_columns_and_virtual_tables_are_rejected(self):
            statements = [
                "CREATE TABLE resources(cache_key TEXT, head BLOB, doomed INTEGER)",
                "CREATE VIEW resources AS SELECT 'PRIVATE' AS cache_key, NULL AS head, 0 AS doomed",
                "CREATE TABLE resources(cache_key TEXT, head BLOB, doomed AS (0))",
            ]
            with closing(sqlite3.connect(":memory:")) as db:
                if db.execute("SELECT sqlite_compileoption_used('ENABLE_FTS5')").fetchone() == (1,):
                    statements.append("CREATE VIRTUAL TABLE resources USING fts5(cache_key, head, doomed)")
            for index, statement in enumerate(statements):
                with closing(sqlite3.connect(self.cache / f"sqldb{index}")) as db:
                    db.execute(statement)
            with self.assertRaises(AuditError):
                scan([self.cache])
            (self.cache / "0000000000000000_0").write_bytes(simple_entry(URL))
            report = scan([self.cache])
            self.assertEqual(report["skipped_entries"], len(statements))
            self.assertEqual(report["unique_beacons"], 1)

        def test_sidecars_stop_the_read_before_connecting(self):
            shard(self.db, [HIT])
            for suffix in ("-wal", "-shm", "-journal"):
                sidecar = self.cache / ("sqldb0" + suffix)
                sidecar.write_bytes(b"")
                with patch("sqlite3.connect", side_effect=AssertionError("active shard opened")):
                    with self.assertRaises(AuditError):
                        scan([self.cache])
                sidecar.unlink()
            self.assertEqual(scan([self.cache])["unique_beacons"], 1)

        def test_closed_wal_shard_reads_without_creating_wal_or_shm(self):
            shard(self.db, [HIT])
            with closing(sqlite3.connect(self.db)) as db:
                self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
            self.assertEqual(scan([self.cache])["matched_entries"], 1)
            self.assertEqual(list(self.cache.iterdir()), [self.db])

        def test_shard_with_exclusive_writer_is_skipped_without_a_busy_wait(self):
            shard(self.db, [HIT])
            script = (
                "import sys\nfrom pathlib import Path\nfrom beaconfence.audit import scan, AuditError\n"
                "try:\n    scan([Path(sys.argv[1])])\nexcept AuditError:\n    print('skipped')\n"
            )
            with closing(sqlite3.connect(self.db)) as db:
                db.execute("BEGIN EXCLUSIVE")
                result = subprocess.run(
                    [sys.executable, "-B", "-c", script, str(self.cache)],
                    capture_output=True, text=True, timeout=5,
                )
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout.strip(), "skipped")
            self.assertEqual(result.stderr, "")

        def test_unsafe_shards_and_lookalike_names_are_not_opened(self):
            original = self.cache / "sqldb0.sqlite"
            shard(original, [HIT])
            os.link(original, self.db)
            (self.cache / "sqldb1").mkdir()
            if os.name != "nt":
                (self.cache / "sqldb2").symlink_to(original)
                os.mkfifo(self.cache / "sqldb3")
                shard(self.cache / "sqldb4", [HIT])
                (self.cache / "sqldb4-journal").symlink_to("missing")
            (self.cache / "0000000000000000_0").write_bytes(simple_entry("https://example.invalid/"))
            with patch("sqlite3.connect", side_effect=AssertionError("unsafe shard opened")):
                report = scan([self.cache])
            self.assertEqual(report["scanned_entries"], 1)
            self.assertEqual(report["matched_entries"], 0)
            self.assertEqual(report["skipped_entries"], 2 if os.name == "nt" else 5)

        def test_late_sidecar_discards_provisional_counts_and_preserves_simple_entries(self):
            shard(self.db, [HIT])
            (self.cache / "0000000000000000_0").write_bytes(simple_entry("https://example.invalid/"))
            real_checked = sqlcache._checked

            def changing(*row):
                result = real_checked(*row)
                (self.cache / "sqldb0-wal").write_bytes(b"")
                return result

            with patch.object(sqlcache, "_checked", side_effect=changing):
                report = scan([self.cache])
            self.assertEqual(report["scanned_entries"], 1)
            self.assertEqual(report["skipped_entries"], 1)
            self.assertEqual(report["unique_beacons"], 0)
            self.assertEqual(report["response_days_utc"], {})

        def test_uri_query_controls_limits_and_authorizer(self):
            folder = self.cache / ("visible #%" if os.name == "nt" else "visible ?mode=rw#%")
            folder.mkdir()
            path = folder / "sqldb0"
            shard(path, [HIT])
            real_connect = sqlite3.connect
            check = []
            statements = []

            def connect(database, **kwargs):
                self.assertEqual(database, path.as_uri() + "?mode=ro&immutable=1&cache=private")
                self.assertIs(kwargs["uri"], True)
                self.assertEqual(kwargs["timeout"], 0)
                db = real_connect(database, **kwargs)
                db.set_trace_callback(statements.append)
                check.append(db)
                return db

            real_prepare = sqlcache._prepare

            def prepare(db, deadline):
                real_prepare(db, deadline)
                self.assertLessEqual(db.getlimit(sqlite3.SQLITE_LIMIT_LENGTH), 1_200_000)
                self.assertEqual(db.getlimit(sqlite3.SQLITE_LIMIT_ATTACHED), 0)
                with self.assertRaises(sqlite3.DatabaseError):
                    db.execute("EXPLAIN SELECT blob FROM blobs")
                with self.assertRaises(sqlite3.DatabaseError):
                    db.execute("EXPLAIN SELECT last_used FROM resources")

            with patch("sqlite3.connect", side_effect=connect), patch.object(
                sqlcache, "_prepare", side_effect=prepare
            ):
                self.assertEqual(scan([folder])["matched_entries"], 1)
            self.assertEqual(len(check), 1)
            self.assertIn("PRAGMA trusted_schema=OFF", statements)
            self.assertIn("PRAGMA query_only=ON", statements)
            self.assertIn("PRAGMA temp_store=MEMORY", statements)
            self.assertIn("PRAGMA mmap_size=0", statements)
            with self.assertRaises(sqlite3.ProgrammingError):
                check[0].execute("SELECT 1")

        def test_deadline_and_size_limits_refuse_before_opening_sqlite(self):
            shard(self.db, [HIT])
            (self.cache / "0000000000000000_0").write_bytes(simple_entry("https://example.invalid/"))
            for setting in ("beaconfence.audit._SQL_SECONDS", "beaconfence.sqlcache._MAX_FILE"):
                with patch(setting, 0), patch("sqlite3.connect", side_effect=AssertionError("opened")):
                    report = scan([self.cache])
                self.assertEqual(report["skipped_entries"], 1)
                self.assertEqual(report["scanned_entries"], 1)
                self.assertEqual(report["matched_entries"], 0)

        def test_sqlite_errors_are_generic_and_budget_exhaustion_is_signalled(self):
            shard(self.db, [HIT, OTHER, SCRIPT])
            with patch("sqlite3.connect", side_effect=sqlite3.OperationalError("PRIVATE-ID")):
                with self.assertRaises(AuditError) as error:
                    scan([self.cache])
                self.assertNotIn("PRIVATE", str(error.exception))
            with patch("beaconfence.audit._MAX_ENTRIES", 1):
                report = scan([self.cache])
            self.assertEqual(report["scanned_entries"], 1)
            self.assertGreaterEqual(report["skipped_entries"], 1)
            with patch.object(sqlcache, "_MAX_METADATA", 1):
                with self.assertRaises(AuditError):
                    scan([self.cache])
