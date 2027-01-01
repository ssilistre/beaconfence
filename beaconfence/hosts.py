"""A reversible, exact-host policy. No directory traversal or DNS lookups."""

import os
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import HOST
from .profiles import unsafe_attributes

MAX_BYTES = 8 * 1024 * 1024
_BOM = b"\xef\xbb\xbf"
_START = b"# BEGIN BeaconFence v1"
_END = b"# END BeaconFence v1"
_JOINED = b" (added newline)"
_NAME = HOST.encode("ascii")
_MAPPINGS = (b"0.0.0.0 " + _NAME, b":: " + _NAME)


class HostsError(ValueError):
    """A refusal to act, with a fixed message safe for a terminal."""


@dataclass(frozen=True)
class Change:
    changed: bool
    applied: bool


def system_path() -> Path:
    if os.name != "nt":
        return Path("/etc/hosts")
    import ctypes

    # Never resolve an elevated write target from an environment variable.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    buffer = ctypes.create_unicode_buffer(32768)
    size = kernel.GetSystemDirectoryW(buffer, len(buffer))
    if not 0 < size < len(buffer):
        raise HostsError("Windows system directory unavailable.")
    return Path(buffer.value) / "drivers" / "etc" / "hosts"


def block_text() -> str:
    """The exact ASCII lines used to block both IP address families."""
    return b"\n".join(_MAPPINGS).decode("ascii")


def _block(newline, joined):
    head = _START + (_JOINED if joined else b"")
    return newline.join((head, *_MAPPINGS, _END, b""))


def _without_block(data):
    """Remove a single intact block, preserving bytes unrelated to it."""
    if b"\x00" in data or b"\r" in data.replace(b"\r\n", b""):
        raise HostsError("Unsupported hosts encoding or line endings.")
    prefix = _BOM if data.startswith(_BOM) else b""
    content = data[len(prefix):]
    if _START not in content and _END not in content:
        return data, False
    invalid = HostsError("Duplicate or edited BeaconFence markers. Resolve them manually.")
    if content.count(_START) != 1 or content.count(_END) != 1:
        raise invalid
    left, start, rest = content.partition(_START)
    if left and not left.endswith(b"\n"):
        raise invalid
    block_and_suffix = start + rest
    joined = rest.startswith(_JOINED)
    newline = b"\r\n" if block_and_suffix.partition(b"\n")[0].endswith(b"\r") else b"\n"
    block = _block(newline, joined)
    if not block_and_suffix.startswith(block):
        raise invalid
    right = block_and_suffix[len(block):]
    if joined and not right:
        if not left.endswith(newline):
            raise invalid
        left = left[:-len(newline)]
    return prefix + left + right, True


def _mapped_elsewhere(data):
    data = data.removeprefix(_BOM)
    for line in data.splitlines():
        aliases = line.partition(b"#")[0].split()[1:]
        if any(name.lower().rstrip(b".") == _NAME for name in aliases):
            return True
    return False


def _plan(data, enable):
    plain, managed = _without_block(data)
    if not enable:
        return plain
    if _mapped_elsewhere(plain):
        raise HostsError("The target already has an unmanaged mapping. No edits made.")
    if managed:
        return data
    newline = b"\r\n" if b"\r\n" in data else b"\n"
    joined = bool(data and data != _BOM and not data.endswith(b"\n"))
    output = data + (newline if joined else b"") + _block(newline, joined)
    if len(output) > MAX_BYTES:
        raise HostsError("The result would exceed the hosts size limit.")
    return output


def _validate(info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or unsafe_attributes(info):
        raise HostsError("Expected a regular, unlinked hosts file.")
    if info.st_size > MAX_BYTES:
        raise HostsError("Hosts file exceeds the size limit.")


def _read(path):
    before = path.lstat()
    _validate(before)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        current = os.fstat(source.fileno())
        _validate(current)
        if not os.path.samestat(before, current):
            raise HostsError("Hosts file changed while opening.")
        data = source.read(MAX_BYTES + 1)
        if len(data) != current.st_size:
            raise HostsError("Hosts file changed while reading.")
    return current, data


def status(path: Path) -> str:
    _, data = _read(path)
    plain, managed = _without_block(data)
    if _mapped_elsewhere(plain):
        return "conflict" if managed else "external"
    return "managed" if managed else "absent"


def _metadata(path, original, fd):
    """Preserve POSIX ownership, mode, ACLs and attributes or abort the change."""
    if os.name == "nt":
        return  # ReplaceFileW merges security information during the swap.
    if getattr(original, "st_flags", 0):
        raise HostsError("Protected hosts file flags require manual configuration.")
    if original.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
        raise HostsError("Unexpected special mode on hosts file.")
    dest = os.fstat(fd)
    if (dest.st_uid, dest.st_gid) != (original.st_uid, original.st_gid):
        os.fchown(fd, original.st_uid, original.st_gid)
    os.fchmod(fd, stat.S_IMODE(original.st_mode))
    if sys.platform == "darwin":
        import ctypes

        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        with path.open("rb") as src:
            # copyfile.h: COPYFILE_ACL | COPYFILE_XATTR; never COPYFILE_DATA.
            if libc.fcopyfile(src.fileno(), fd, None, 1 | 4) != 0:
                raise OSError(ctypes.get_errno(), "Cannot preserve hosts metadata")
    elif hasattr(os, "listxattr"):
        attrs = set(os.listxattr(path, follow_symlinks=False))
        inherited = set(os.listxattr(fd))
        if inherited - attrs:
            raise HostsError("The temporary file inherited unexpected attributes.")
        for key in attrs:
            value = os.getxattr(path, key, follow_symlinks=False)
            if key not in inherited or os.getxattr(fd, key) != value:
                os.setxattr(fd, key, value)
    elif not sys.platform.startswith("linux"):
        raise HostsError("Use a manual hosts rule on this Unix variant.")


def _replace(path, temporary):
    if os.name != "nt":
        os.replace(temporary, path)
        return
    import ctypes

    # On Windows a failed ReplaceFileW can leave the old file renamed. Giving
    # it a backup name lets us restore that file without overwriting a new one.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    backup = temporary.with_suffix(".bak")
    if backup.exists():
        raise HostsError("A recovery file already exists. No edits made.")
    ok = kernel.ReplaceFileW(str(path), str(temporary), str(backup), 0, None, None)
    if not ok:
        error = ctypes.get_last_error()
        if backup.exists() and not path.exists():
            backup.rename(path)
        raise ctypes.WinError(error)
    try:
        backup.unlink()
    except OSError:
        raise HostsError("Hosts change applied, but backup cleanup failed. Review .beaconfence-*.bak.") from None


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_mtime_ns, info.st_ctime_ns)


def _write(path, original, before, after):
    fd, name = tempfile.mkstemp(prefix=".beaconfence-", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as dest:
            dest.write(after)
            dest.flush()
            _metadata(path, original, dest.fileno())
            os.fsync(dest.fileno())
        current, latest = _read(path)
        if _identity(current) != _identity(original) or latest != before:
            raise HostsError("Another editor changed the file. Retry after reviewing it.")
        _replace(path, temporary)
    finally:
        temporary.unlink(missing_ok=True)


def update(path: Path, *, enable: bool, apply: bool = False) -> Change:
    """Plan by default. Only the CLI's explicit --apply path commits a change."""
    original, data = _read(path)
    result = _plan(data, enable)
    if result == data or not apply:
        return Change(result != data, False)

    lock = path.with_name(".beaconfence.lock")
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise HostsError("Another edit is active or a stale .beaconfence.lock remains.") from None
    applied = False
    try:
        _write(path, original, data, result)
        applied = True
    finally:
        try:
            os.close(fd)
            lock.unlink()
        except OSError:
            # Preserve an earlier write failure or a Windows backup warning.
            if applied:
                raise HostsError("Hosts change applied, but .beaconfence.lock cleanup failed.") from None
    return Change(True, True)
