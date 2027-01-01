"""Offline Chromium SQL cache shards. Read only bounded resources metadata."""

import os
import re
import stat
import struct
import time
import zlib
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Iterator, Optional, Union

from .profiles import unsafe_attributes

try:
    import sqlite3
except (ImportError, OSError):
    sqlite3 = None


_MAX_FILE = 256 * 1024 * 1024
_MAX_KEY = 64 * 1024
_MAX_INFO = 1024 * 1024
_MAX_METADATA = 64 * 1024 * 1024
_MAX_SECONDS = 5
_MASK = 0xFFFFFFFF
_COLUMNS = {
    "res_id": "INTEGER", "last_used": "INTEGER", "hints": "INTEGER",
    "body_end": "INTEGER", "bytes_usage": "INTEGER", "doomed": "INTEGER",
    "check_sum": "INTEGER", "cache_key_hash": "INTEGER", "cache_key": "TEXT", "head": "BLOB",
}
_SHARED_COLUMNS = {"shared_cache_db_id": "INTEGER", "shared_cache_row_id": "INTEGER"}
# Reject oversized values in SQLite before materializing them in Python.
# NULL is a legitimate empty head; integer 0 instead signals a bad head.
_LIVE_ROWS = (
    "SELECT CASE WHEN typeof(cache_key)='text' AND octet_length(cache_key)<=? THEN cache_key END,"
    " CASE WHEN head IS NULL THEN NULL WHEN typeof(head)='blob' AND length(head)<=? THEN head ELSE 0 END,"
    " CASE WHEN typeof(cache_key_hash)='integer' THEN cache_key_hash END,"
    " CASE WHEN typeof(check_sum)='integer' THEN check_sum END"
    " FROM main.resources NOT INDEXED WHERE doomed=0 LIMIT ?"
)


def _persistent_hash(key: bytes) -> int:
    """Chromium base::PersistentHash (SuperFastHash), for ASCII cache keys."""
    value = len(key)
    end = len(key) & ~3
    for low, high in struct.iter_unpack("<HH", memoryview(key)[:end]):
        value += low
        value = (value ^ (value << 16) ^ (high << 11)) & _MASK
        value += value >> 11
    remaining = len(key) - end
    if remaining:
        value += int.from_bytes(key[end:end + 2], "little")
        left, right = {1: (10, 1), 2: (11, 17), 3: (16, 11)}[remaining]
        value ^= value << left
        if remaining == 3:
            value ^= key[-1] << 18
        value &= _MASK
        value += value >> right
    for left, right in ((3, 5), (4, 17), (25, 6)):
        value = (value ^ (value << left)) & _MASK
        value += value >> right
    return value & _MASK


def _checked(key, head, key_hash, checksum) -> Optional[tuple[bytes, bytes]]:
    if head is None:
        head = b""
    if not isinstance(key, str) or not 0 < len(key) <= _MAX_KEY or not key.isascii():
        return None
    if not isinstance(head, bytes) or len(head) > _MAX_INFO:
        return None
    if not all(type(n) is int and -(1 << 31) <= n < (1 << 31) for n in (key_hash, checksum)):
        return None
    key = key.encode("ascii")
    if _persistent_hash(key) != key_hash & _MASK:
        return None
    # SqlPersistentStore::CalculateCheckSum appends the hash in network order.
    if zlib.crc32(struct.pack(">i", key_hash), zlib.crc32(head)) != checksum & _MASK:
        return None
    return key, head


def _windows_reader(path: Path) -> int:
    """Deny writers and deletion while SQLite has the file open."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )
    create.restype = wintypes.HANDLE
    # GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT
    handle = create(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise OSError
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        kernel.CloseHandle(wintypes.HANDLE(handle))
        raise


def _state(info: os.stat_result) -> tuple:
    if not stat.S_ISREG(info.st_mode) or unsafe_attributes(info) or info.st_nlink != 1:
        raise ValueError
    if not 512 <= info.st_size <= _MAX_FILE:
        raise ValueError
    # On Windows stat() can report creation time where fstat() reports
    # change time (CPython #157671). Compare like fields across the APIs.
    stamp = getattr(info, "st_birthtime_ns", None) if os.name == "nt" else info.st_ctime_ns
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, stamp


def _quiet(path: Path) -> tuple:
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            os.lstat(path.with_name(path.name + suffix))
        except FileNotFoundError:
            continue
        raise ValueError
    return _state(os.lstat(path))


@contextmanager
def _offline(root: Path, directory: Union[Path, int], name: str) -> Iterator[str]:
    """Check identity and sidecars on both sides of an immutable SQLite read."""
    if not re.fullmatch(r"sqldb[0-9]+", name):
        raise ValueError
    folder = root.absolute() if isinstance(directory, int) else directory
    if isinstance(directory, int) and not os.path.samestat(os.fstat(directory), os.lstat(folder)):
        raise ValueError
    path = folder / name
    before = _quiet(path)
    if isinstance(directory, int):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    else:
        fd = _windows_reader(path)
    try:
        opened = os.fstat(fd)
        if _state(opened) != before:
            raise ValueError
        if os.name != "nt":
            import fcntl

            # SQLite's own immutable reader does not check for writer locks.
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            fcntl.lockf(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        header = os.read(fd, 105)
        # Small schema only. Page one must be a leaf of sqlite_schema, with at
        # most 64 objects, before allowing SQLite to materialize that schema.
        if len(header) != 105 or header[:16] != b"SQLite format 3\0":
            raise ValueError
        if header[100] != 13 or int.from_bytes(header[103:105], "big") > 64:
            raise ValueError
        if _quiet(path) != before:
            raise ValueError
        yield path.as_uri() + "?mode=ro&immutable=1&cache=private"
        # Compare change time on the same open handle, including on Windows.
        finished = os.fstat(fd)
        if finished.st_ctime_ns != opened.st_ctime_ns or _state(finished) != before or _quiet(path) != before:
            raise ValueError
    finally:
        os.close(fd)


def _authorize(action, table, column, database, origin):
    if origin is None and action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if origin is None and action == sqlite3.SQLITE_FUNCTION:
        if column in ("typeof", "length", "octet_length"):
            return sqlite3.SQLITE_OK
    if origin is None and action == sqlite3.SQLITE_READ and database == "main":
        if table == "resources" and column in ("cache_key", "head", "cache_key_hash", "check_sum", "doomed"):
            return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _prepare(db, deadline: float) -> None:
    for setting, limit in (
        (sqlite3.SQLITE_LIMIT_LENGTH, _MAX_KEY + _MAX_INFO + 4096),
        (sqlite3.SQLITE_LIMIT_SQL_LENGTH, 16384),
        (sqlite3.SQLITE_LIMIT_COLUMN, 32),
        (sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 16),
        (sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 3),
        (sqlite3.SQLITE_LIMIT_VDBE_OP, 5000),
        (sqlite3.SQLITE_LIMIT_FUNCTION_ARG, 8),
        (sqlite3.SQLITE_LIMIT_ATTACHED, 0),
        (sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 4),
        (sqlite3.SQLITE_LIMIT_TRIGGER_DEPTH, 0),
        (sqlite3.SQLITE_LIMIT_WORKER_THREADS, 0),
    ):
        db.setlimit(setting, limit)
    db.set_progress_handler(lambda: time.monotonic() >= deadline, 1000)
    if hasattr(db, "setconfig") and hasattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE"):
        db.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON")
    if db.execute("PRAGMA trusted_schema").fetchone() != (0,):
        raise ValueError
    if db.execute("PRAGMA query_only").fetchone() != (1,):
        raise ValueError
    db.execute("PRAGMA temp_store=MEMORY")
    db.execute("PRAGMA mmap_size=0")
    db.execute("PRAGMA cache_size=-512")
    # Inspect catalog metadata before resolving resources. Views, triggers and
    # virtual tables have no ordinary table/index root page.
    schema = db.execute("SELECT type, name, rootpage FROM main.sqlite_schema")
    resources = False
    for kind, name, page in schema:
        if kind not in ("table", "index") or not isinstance(page, int) or page < 2:
            raise ValueError
        if kind == "table" and name == "resources":
            resources = True
    if not resources:
        raise ValueError
    columns = {}
    for _, name, kind, _, _, _, hidden in db.execute("PRAGMA main.table_xinfo(resources)"):
        if hidden or not isinstance(kind, str):
            raise ValueError
        columns[name] = kind.upper()
    if columns not in (_COLUMNS, {**_COLUMNS, **_SHARED_COLUMNS}):
        raise ValueError
    db.set_authorizer(_authorize)


def rows(root: Path, directory: Union[Path, int], name: str, limit: int, deadline: float):
    """Yield validated live key/head pairs. A None marks a skipped record."""
    if sqlite3 is None or not hasattr(sqlite3.Connection, "setlimit"):
        raise ValueError
    deadline = min(deadline, time.monotonic() + _MAX_SECONDS)
    remaining = _MAX_METADATA
    try:
        with _offline(root, directory, name) as uri, closing(
            sqlite3.connect(uri, uri=True, timeout=0, cached_statements=0)
        ) as db:
            _prepare(db, deadline)
            # Non-ASCII bytes become non-ASCII replacement characters and fail
            # _checked without aborting iteration over the remaining rows.
            db.text_factory = lambda value: value.decode("ascii", "replace")
            query = _LIVE_ROWS
            if sqlite3.sqlite_version_info < (3, 43, 0):
                query = query.replace("octet_length", "length")
            records = db.execute(query, (_MAX_KEY, _MAX_INFO, limit + 1))
            for number, row in enumerate(records):
                remaining -= sum(len(v) for v in row if isinstance(v, (str, bytes)))
                if number == limit or remaining < 0 or time.monotonic() >= deadline:
                    yield None
                    break
                yield _checked(*row)
    except (sqlite3.Error, OSError, ImportError, OverflowError, MemoryError):
        raise ValueError from None
