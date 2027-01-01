"""Exercise the native file guards directly, using an isolated, synthetic shard."""

import os
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from beaconfence import profiles, sqlcache
from tests.test_sqlcache import HIT, shard, sqlite3


class WindowsTimestamps(unittest.TestCase):
    def test_windows_stat_and_fstat_ctime_can_have_different_meanings(self):
        common = {
            "st_mode": 0o100600, "st_nlink": 1, "st_size": 4096,
            "st_mtime_ns": 5, "st_ino": 3, "st_dev": 2,
        }
        for extra in ({}, {"st_birthtime_ns": 1}):
            by_path = SimpleNamespace(**common, **extra, st_ctime_ns=1)
            by_handle = SimpleNamespace(**common, **extra, st_ctime_ns=4)
            with patch.object(sqlcache, "os", SimpleNamespace(name="nt")):
                self.assertEqual(sqlcache._state(by_path), sqlcache._state(by_handle))
                by_handle.st_mtime_ns = 6
                self.assertNotEqual(sqlcache._state(by_path), sqlcache._state(by_handle))
            with patch.object(sqlcache, "os", SimpleNamespace(name="posix")):
                by_handle.st_mtime_ns = 5
                self.assertNotEqual(sqlcache._state(by_path), sqlcache._state(by_handle))


if sqlite3 and hasattr(sqlite3.Connection, "setlimit"):
    class NativeFileGuard(unittest.TestCase):
        def test_file_identity_and_immutable_sqlite_reader_agree(self):
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder).resolve()
                db_file = root / "sqldb0"
                shard(db_file, [HIT])
                snapshot = sqlcache._quiet(db_file)
                if os.name == "nt":
                    fd = sqlcache._windows_reader(db_file)
                    try:
                        self.assertEqual(sqlcache._state(os.fstat(fd)), snapshot)
                        with self.assertRaises(PermissionError):
                            db_file.open("r+b").close()
                    finally:
                        os.close(fd)
                with profiles.local_directory(root) as directory, sqlcache._offline(
                    root, directory, db_file.name
                ) as uri, closing(sqlite3.connect(uri, uri=True, timeout=0)) as db:
                    self.assertGreater(db.execute("PRAGMA main.page_size").fetchone()[0], 0)
                    with self.assertRaises(sqlite3.OperationalError):
                        db.execute("DELETE FROM resources")
                    sqlcache._prepare(db, time.monotonic() + 5)
                    self.assertEqual(db.execute("SELECT doomed FROM resources").fetchall(), [(0,)])
                self.assertEqual(sqlcache._quiet(db_file), snapshot)
                self.assertEqual(list(root.iterdir()), [db_file])
