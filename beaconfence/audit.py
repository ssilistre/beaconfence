"""Read Chromium Simple and SQL cache metadata, returning only aggregate counts."""

import os
import re
import stat
import struct
import time
import zlib
from datetime import timezone
from email.utils import parsedate_to_datetime
from hashlib import sha256
from pathlib import Path
from typing import BinaryIO, Iterable, Optional, Union
from urllib.parse import parse_qs, urlsplit

from . import HOST, sqlcache
from .profiles import local_directory, unsafe_attributes

# functools.lru_cache exposes the original callable via __wrapped__. Avoid
# retaining raw URLs in urllib's process-wide cache after an audit completes.
_split_url = getattr(urlsplit, "__wrapped__", urlsplit)
_RECORD = struct.Struct("<QIIII")
_HEADER_MAGIC = 0xFCFB6D1BA7725C30
_EOF_MAGIC = 0xF4FA6F45970D41D8
_CRC32 = 1
_KEY_SHA256 = 2
_MAX_FILE = 256 * 1024 * 1024
_MAX_KEY = 64 * 1024
_MAX_INFO = 1024 * 1024
_MAX_ENTRIES = 100_000
_MAX_SHARDS = 32
_SQL_SECONDS = 10
_HEX = re.compile(r"(?:[0-9a-f]{16,}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})", re.I)
_HTTP_DATE = re.compile(
    rb"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} [A-Za-z]{3} [0-9]{4} "
    rb"[0-9]{2}:[0-9]{2}:[0-9]{2} (?:GMT|UTC|[+-](?:[01][0-9]|2[0-3])[0-5][0-9])",
    re.I,
)


class AuditError(Exception):
    """No supported cache entries were readable."""


def _date(headers: list[bytes]) -> Optional[str]:
    dates = []
    for header in headers:
        name, colon, value = header.partition(b":")
        if colon and name.lower() == b"date":
            dates.append(value.strip())
    # The email parser alone tolerates suffixes and normalizes invalid UTC offsets.
    if len(dates) != 1 or not _HTTP_DATE.fullmatch(dates[0]):
        return None
    try:
        parsed = parsedate_to_datetime(dates[0].decode("ascii"))
        if parsed.tzinfo is not None:
            return parsed.astimezone(timezone.utc).date().isoformat()
    except (ValueError, OverflowError, TypeError, IndexError):
        pass
    return None


def _http(info: bytes) -> tuple[bool, Optional[str]]:
    """Read just the length-prefixed HttpResponseInfo v3 header block."""
    if not info:
        return False, None
    length, flags = struct.unpack_from("<II", info)
    if length != len(info) - 4 or length % 4 or flags & 0xFF != 3:
        raise ValueError
    offset = 8
    if flags & 0x80000000:
        extra, = struct.unpack_from("<I", info, offset)
        offset += 4
        if extra & 4:  # original response time
            offset += 8
    offset += 16  # request and response times
    size, = struct.unpack_from("<I", info, offset)
    offset += 4
    if size > min(len(info) - offset, 256 * 1024):
        raise ValueError
    block = info[offset:offset + size]
    if not block.endswith(b"\0\0") or b"\0\0" in block[:-2] or block.count(b"\0") > 1024:
        raise ValueError
    if b"\r" in block or b"\n" in block:
        raise ValueError
    status, *headers = block[:-2].split(b"\0")
    match = re.fullmatch(rb"HTTP/[0-9](?:\.[0-9])? ([1-5][0-9]{2})(?: .*)?", status)
    if not match:
        raise ValueError
    return match[1].startswith(b"2"), _date(headers)


def _read(file: BinaryIO, size: int) -> tuple[bytes, bool, Optional[str]]:
    """Bound all reads. Only seek across stream 1, which contains the body."""
    magic, version, length, _, _ = _RECORD.unpack(file.read(_RECORD.size))
    if magic != _HEADER_MAGIC or version != 5 or not 0 < length <= _MAX_KEY:
        raise ValueError
    file.seek(size - _RECORD.size)
    magic, flags, crc, info_size, _ = _RECORD.unpack(file.read(_RECORD.size))
    if magic != _EOF_MAGIC or flags & ~(_CRC32 | _KEY_SHA256) or info_size > _MAX_INFO:
        raise ValueError
    digest_size = 32 if flags & _KEY_SHA256 else 0
    body_end = size - 2 * _RECORD.size - digest_size - info_size
    if body_end < _RECORD.size + length:
        raise ValueError
    file.seek(_RECORD.size)
    key = file.read(length)
    file.seek(body_end)
    magic, body_flags, _, _, _ = _RECORD.unpack(file.read(_RECORD.size))
    if magic != _EOF_MAGIC or body_flags & ~_CRC32 or len(key) != length:
        raise ValueError
    info = file.read(info_size)
    if len(info) != info_size or (flags & _CRC32 and zlib.crc32(info) != crc):
        raise ValueError
    if digest_size and file.read(digest_size) != sha256(key).digest():
        raise ValueError
    success, day = _http(info)
    return key, success, day


def _entry(directory: Union[int, Path], path: str) -> tuple[bytes, bool, Optional[str]]:
    fd = directory if isinstance(directory, int) else None
    before = os.stat(path, dir_fd=fd, follow_symlinks=False)
    if not stat.S_ISREG(before.st_mode) or unsafe_attributes(before) or before.st_nlink != 1:
        raise ValueError
    if not 3 * _RECORD.size < before.st_size <= _MAX_FILE:
        raise ValueError

    def opener(name, flags):
        if fd is not None:
            flags |= os.O_NONBLOCK | os.O_NOFOLLOW
        return os.open(name, flags, dir_fd=fd)

    # Do not let read-ahead pull any of the body into memory.
    with open(path, "rb", buffering=0, opener=opener) as file:
        current = os.fstat(file.fileno())
        if not stat.S_ISREG(current.st_mode) or not os.path.samestat(before, current):
            raise ValueError
        result = _read(file, before.st_size)
        after = os.fstat(file.fileno())
        if before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
            raise ValueError
        return result


def _resource(key: bytes) -> str:
    # Chromium uses credential/upload/[isolation key ]URL. An isolation key
    # may itself contain URLs, so only the final resource can be a match.
    prefix = re.match(rb"[01]/-?[0-9]{1,19}/", key)
    if not prefix:
        raise ValueError
    url = key[prefix.end():].decode("ascii")
    if url.startswith("_dk_"):
        isolation, space, url = url.rpartition(" ")
        if not space or len(isolation) <= 4:
            raise ValueError
    if re.search(r"[\x00-\x20\x7f\\]|%(?![0-9a-fA-F]{2})", url):
        raise ValueError
    return url


def _route(page: str) -> str:
    # A title or a query parameter containing "/chat/" is not a page route.
    match = re.match(r"(?:(?i:https://claude\.ai))?/(chat|scheduled)(?:[/?#]|$)", page)
    return match[1] if match else ""


def _hex_fields(fields: dict[str, list[str]]) -> set[bytes]:
    return {
        sha256((name + "\0" + values[0]).encode()).digest()
        for name, values in fields.items()
        if name and len(set(values)) == 1 and _HEX.fullmatch(values[0])
    }


class _Summary:
    def __init__(self):
        self.counts = {
            "scanned_entries": 0, "skipped_entries": 0, "matched_entries": 0,
            "unique_beacons": 0, "with_http_2xx": 0, "with_title": 0,
            "with_page_url": 0, "with_user_id": 0, "chat_routes": 0,
            "scheduled_routes": 0, "script_entries": 0, "stable_hex_fields": 0,
            "field_counts": {}, "response_days_utc": {},
        }
        self.seen = set()
        self.successes = set()
        self.days = set()
        self.stable = set()

    def add(self, key: bytes, success: bool, day: Optional[str]) -> None:
        url = _resource(key)
        resource = _split_url(url)
        if not resource.hostname or not resource.scheme or resource.port == 0:
            raise ValueError
        if resource.scheme != "https" or resource.netloc.lower() not in (HOST, HOST + ":443"):
            return
        if "#" in url:
            return
        fields = None
        if resource.path.startswith("/images/") and resource.query:
            fields = parse_qs(resource.query, keep_blank_values=True, errors="strict", max_num_fields=256)
        if resource.path.endswith(".js"):
            self.counts["script_entries"] += 1
        if fields is None:
            return

        token = sha256(url.encode("ascii")).digest()
        self.counts["matched_entries"] += 1
        if success:
            self.successes.add(token)
        if day and (token, day) not in self.days:
            self.days.add((token, day))
            days = self.counts["response_days_utc"]
            days[day] = days.get(day, 0) + 1
        if token in self.seen:
            return

        self.seen.add(token)
        sizes = self.counts["field_counts"]
        size = str(len(fields))
        sizes[size] = sizes.get(size, 0) + 1
        self.counts["with_title"] += int(any(fields.get("t", [])))
        self.counts["with_user_id"] += int(any(fields.get("ui", [])))
        pages = fields.get("u", [])
        self.counts["with_page_url"] += int(any(pages))
        routes = {_route(page) for page in pages}
        self.counts["chat_routes"] += int("chat" in routes)
        self.counts["scheduled_routes"] += int("scheduled" in routes)
        if len(self.seen) == 1:
            self.stable = _hex_fields(fields)
        elif self.stable:
            self.stable.intersection_update(_hex_fields(fields))

    def report(self) -> dict:
        if not self.counts["scanned_entries"]:
            raise AuditError("No readable Chromium cache entries.")
        self.counts["unique_beacons"] = len(self.seen)
        self.counts["with_http_2xx"] = len(self.successes)
        if len(self.seen) >= 2:
            self.counts["stable_hex_fields"] = len(self.stable)
        return self.counts


def _sql_shard(summary: _Summary, root: Path, directory: Union[int, Path],
               name: str, deadline: float) -> _Summary:
    # Commit only aggregate state, and only after the final offline checks.
    draft = _Summary()
    draft.counts = {k: v.copy() if isinstance(v, dict) else v for k, v in summary.counts.items()}
    draft.seen = summary.seen.copy()
    draft.successes = summary.successes.copy()
    draft.days = summary.days.copy()
    draft.stable = summary.stable.copy()
    remaining = _MAX_ENTRIES - draft.counts["scanned_entries"]
    for row in sqlcache.rows(root, directory, name, remaining, deadline):
        try:
            if row is None:
                raise ValueError
            key, head = row
            draft.add(key, *_http(head))
        except (ValueError, struct.error, OverflowError):
            draft.counts["skipped_entries"] += 1
        else:
            draft.counts["scanned_entries"] += 1
    return draft


def scan(paths: Iterable[Path]) -> dict:
    """Inspect direct cache files. Suppress all untrusted diagnostic text."""
    summary = _Summary()
    counts = summary.counts
    shards = 0
    deadline = None
    for path in paths:
        try:
            with local_directory(path) as directory, os.scandir(directory) as files:
                for entry in files:
                    if re.fullmatch(r"sqldb[0-9]+", entry.name):
                        shards += 1
                        if deadline is None:
                            deadline = time.monotonic() + _SQL_SECONDS
                        try:
                            if shards > _MAX_SHARDS or counts["scanned_entries"] >= _MAX_ENTRIES:
                                raise ValueError
                            if time.monotonic() >= deadline:
                                raise ValueError
                            summary = _sql_shard(summary, path, directory, entry.name, deadline)
                            counts = summary.counts
                        except (OSError, ValueError, MemoryError):
                            counts["skipped_entries"] += 1
                        continue
                    if re.fullmatch(r"data_[0-9]+", entry.name):
                        counts["skipped_entries"] += 1
                    if not re.fullmatch(r"[0-9a-fA-F]{16}_0", entry.name):
                        continue
                    if counts["scanned_entries"] >= _MAX_ENTRIES:
                        counts["skipped_entries"] += 1
                        continue
                    try:
                        summary.add(*_entry(directory, entry.path))
                    except (OSError, ValueError, struct.error, OverflowError):
                        counts["skipped_entries"] += 1
                    else:
                        counts["scanned_entries"] += 1
        except (OSError, ValueError):
            counts["skipped_entries"] += 1
    return summary.report()
