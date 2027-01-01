"""Known Claude Desktop cache locations and local, no-link directory access."""

import os
import stat
import sys
from contextlib import contextmanager
from pathlib import Path, PureWindowsPath
from typing import Iterable, Iterator, Mapping, Union


def candidates(platform: str, home: Path, env: Mapping[str, str]) -> Iterable[Path]:
    """Build candidate paths without touching the filesystem or expanding user input."""
    def root(name: str, default: str) -> Path:
        path = Path(env.get(name) or default)
        if path.is_absolute() or (platform == "win32" and PureWindowsPath(path).is_absolute()):
            return path
        return home / default

    if platform == "darwin":
        base = home / "Library" / "Application Support" / "Claude"
        yield base / "Cache" / "Cache_Data"
        yield base / "Cache.noindex" / "Cache_Data"
    elif platform == "win32":
        yield root("APPDATA", "AppData/Roaming") / "Claude/Cache/Cache_Data"
        local = root("LOCALAPPDATA", "AppData/Local")
        for family in ("claude_pzs8sxrjxfjjc", "anthropicpbc.claude_fnn82j28hfe8t"):
            yield local / "Claude-Data" / family / "Cache/Cache_Data"
            legacy = local / "Packages" / family / "LocalCache/Roaming/Claude"
            yield legacy / "Cache/Cache_Data"
    else:
        config = root("XDG_CONFIG_HOME", ".config")
        cache = root("XDG_CACHE_HOME", ".cache")
        yield config / "Claude/Cache/Cache_Data"
        if cache != config:
            yield cache / "Claude/Cache/Cache_Data"


def unsafe_attributes(info: os.stat_result) -> bool:
    # Refuse junctions and placeholders, including Windows RECALL_ON_OPEN
    # and RECALL_ON_DATA_ACCESS. A local audit must not hydrate a cloud file.
    mask = stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE | 0x40000 | 0x400000
    return bool(getattr(info, "st_file_attributes", 0) & mask)


def _macos_path(path: Path) -> Path:
    # Temporary folders on macOS commonly start with these system aliases.
    # Never open a symlink target supplied by the filesystem.
    if path.parts[:2] in (("/", "var"), ("/", "tmp")):
        name = path.parts[1]
        try:
            target = os.readlink("/" + name)
        except OSError:
            return path
        if target in ("private/" + name, "/private/" + name):
            return Path("/private", *path.parts[1:])
    return path


def _windows_directory(path: Path) -> Path:
    import ctypes

    if not path.is_absolute():
        if path.drive:
            raise ValueError
        path = Path.cwd() / path
    # Reject UNC, device namespaces and redirected drive letters before metadata I/O.
    if len(path.drive) != 2 or not path.drive[0].isalpha() or path.drive[1] != ":":
        raise ValueError
    drive_type = ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(path.anchor))
    if drive_type not in (2, 3, 6):  # removable, fixed, RAM disk
        raise ValueError
    current = Path(path.anchor)
    for part in path.parts[1:]:
        if ":" in part or part.endswith((" ", ".")):
            raise ValueError
        current /= part
        info = os.lstat(current)
        if unsafe_attributes(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError
    return current


@contextmanager
def local_directory(path: Path) -> Iterator[Union[Path, int]]:
    """Use the same safeguards during discovery and for explicit CLI directories."""
    if str(path).replace("\\", "/").startswith(("//", "/??/")):
        raise ValueError
    if os.name == "nt":
        yield _windows_directory(path)
        return
    if sys.platform == "darwin":
        path = _macos_path(path)

    # Resolve one component at a time relative to the already opened parent.
    # This pins the directory even if names are replaced while scanning it.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path.anchor or ".", flags)
    try:
        parts = path.parts[1:] if path.anchor else path.parts
        for part in parts:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def discover(*, include_inaccessible: bool = False) -> list[Path]:
    """Ignore absent candidates. An audit retries other failures to report partial coverage."""
    try:
        home = Path.home()
    except (OSError, RuntimeError, ValueError):
        return []
    found = []
    for path in candidates(sys.platform, home, os.environ):
        try:
            with local_directory(path):
                found.append(path)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            if include_inaccessible:
                found.append(path)
    return found
