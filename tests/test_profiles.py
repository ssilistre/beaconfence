"""Only fabricated paths are used, including for automatic discovery."""

import ctypes
import os
import stat
import tempfile
import unittest
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import SimpleNamespace
from unittest.mock import Mock, patch

from beaconfence import profiles
from beaconfence.profiles import _windows_directory, candidates, discover


class DesktopProfiles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()

    def test_mac_paths_need_no_existing_profile(self):
        base = self.home / "Library" / "Application Support" / "Claude"
        with patch("os.stat", side_effect=AssertionError("filesystem probe")):
            paths = list(candidates("darwin", self.home, {}))
        self.assertIn(base / "Cache" / "Cache_Data", paths)
        self.assertIn(base / "Cache.noindex" / "Cache_Data", paths)
        self.assertTrue(all(path.name == "Cache_Data" for path in paths))

    def test_mac_system_aliases_only_expand_to_the_known_private_directories(self):
        with patch("beaconfence.profiles.Path", PurePosixPath):
            for component in ("var", "tmp"):
                directory = PurePosixPath("/", component, "synthetic", "Cache_Data")
                with patch("os.readlink", return_value="private/" + component):
                    self.assertEqual(
                        profiles._macos_path(directory),
                        PurePosixPath("/private", component, "synthetic", "Cache_Data"),
                    )
                with patch("os.readlink", return_value="/untrusted"):
                    self.assertEqual(profiles._macos_path(directory), directory)
            with patch("os.readlink", side_effect=AssertionError("unexpected link lookup")):
                other = PurePosixPath("/Users/Example/Cache_Data")
                self.assertEqual(profiles._macos_path(other), other)

    def test_win32_classic_store_and_legacy_paths(self):
        local = self.home / "local"
        env = {"APPDATA": str(self.home / "roam"), "LOCALAPPDATA": str(local)}
        paths = list(candidates("win32", self.home, env))
        self.assertIn(self.home / "roam/Claude/Cache/Cache_Data", paths)
        for family in ("claude_pzs8sxrjxfjjc", "anthropicpbc.claude_fnn82j28hfe8t"):
            self.assertIn(local / "Claude-Data" / family / "Cache/Cache_Data", paths)
            legacy = local / "Packages" / family / "LocalCache/Roaming/Claude"
            self.assertIn(legacy / "Cache/Cache_Data", paths)
        self.assertEqual(len(paths), len(set(paths)))
        self.assertIn(
            self.home / "AppData/Roaming/Claude/Cache/Cache_Data",
            list(candidates("win32", self.home, {})),
        )

    def test_unix_absolute_xdg_and_fallbacks(self):
        env = {"XDG_CONFIG_HOME": str(self.home / "settings"), "XDG_CACHE_HOME": "relative"}
        paths = list(candidates("linux", self.home, env))
        self.assertIn(self.home / "settings/Claude/Cache/Cache_Data", paths)
        self.assertIn(self.home / ".cache/Claude/Cache/Cache_Data", paths)
        self.assertTrue(all(path.is_absolute() for path in paths))
        defaults = list(candidates("freebsd14", self.home, {}))
        self.assertIn(self.home / ".config/Claude/Cache/Cache_Data", defaults)

    def test_discover_only_existing_local_directories(self):
        profile = self.home / "xdg/Claude/Cache/Cache_Data"
        profile.mkdir(parents=True)
        file = self.home / ".cache/Claude/Cache/Cache_Data"
        file.parent.mkdir(parents=True)
        file.write_bytes(b"not a directory")
        with patch("beaconfence.profiles.sys.platform", "linux"), patch.object(
            Path, "home", return_value=self.home
        ), patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.home / "xdg")}, clear=True):
            self.assertEqual(discover(), [profile])

    def test_unavailable_home_is_safe(self):
        with patch.object(Path, "home", side_effect=RuntimeError("PRIVATE-HOME")):
            self.assertEqual(discover(), [])

    def test_unc_is_refused_before_any_probe(self):
        paths = [
            Path(r"\\example.invalid\share\Cache_Data"),
            Path("//example.invalid/share/Cache_Data"),
            Path(r"\\?\UNC\example.invalid\share\Cache_Data"),
            Path(r"\\.\pipe\Cache_Data"),
        ]
        with patch("beaconfence.profiles.candidates", return_value=paths), patch.object(
            Path, "home", return_value=self.home
        ), patch("os.open", side_effect=AssertionError("unexpected open")), patch(
            "os.lstat", side_effect=AssertionError("unexpected lstat")
        ), patch("os.stat", side_effect=AssertionError("unexpected stat")):
            self.assertEqual(discover(), [])

    def test_windows_rejects_network_drives_and_junctions_before_descent(self):
        path = PureWindowsPath(r"C:\fake\Claude\Cache\Cache_Data")
        kernel = SimpleNamespace(GetDriveTypeW=Mock(return_value=4))
        directory = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0)
        junction = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400)
        with patch("beaconfence.profiles.Path", PureWindowsPath), patch.object(
            ctypes, "windll", SimpleNamespace(kernel32=kernel), create=True
        ):
            with patch("os.lstat", side_effect=AssertionError("network drive accessed")):
                with self.assertRaises(ValueError):
                    _windows_directory(path)
            kernel.GetDriveTypeW.return_value = 3
            with patch("os.lstat", side_effect=[directory, junction, directory, directory]):
                with self.assertRaises(ValueError):
                    _windows_directory(path)
            with patch("os.lstat", return_value=directory):
                self.assertEqual(_windows_directory(path), path)

    def test_discover_rejects_links_in_parent_components(self):
        if os.name == "nt":
            # Ordinary Windows users may lack the right to create symlinks.
            attributes = SimpleNamespace(st_file_attributes=0x400, st_mode=stat.S_IFDIR)
            with patch("os.lstat", return_value=attributes), patch.object(
                Path, "home", return_value=self.home
            ), patch.dict(os.environ, {}, clear=True):
                self.assertEqual(discover(), [])
        else:
            real = self.home / "elsewhere"
            (real / "Claude/Cache/Cache_Data").mkdir(parents=True)
            (self.home / ".config").symlink_to(real, target_is_directory=True)
            with patch("beaconfence.profiles.sys.platform", "linux"), patch.object(
                Path, "home", return_value=self.home
            ), patch.dict(os.environ, {}, clear=True):
                self.assertEqual(discover(), [])
