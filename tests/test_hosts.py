"""No test here accepts a system hosts file as its target."""

import os
import random
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from beaconfence import hosts


class ManagedHosts(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "hosts"
        self.base = b"# local configuration\n127.0.0.1 localhost\n"
        self.path.write_bytes(self.base)

    def change(self, enabled=True):
        return hosts.update(self.path, enable=enabled, apply=True)

    def test_roundtrip_preserves_bom_newlines_unrelated_bytes_and_ownership(self):
        for data in (b"", b"\xef\xbb\xbf", b"\xef\xbb\xbf# note", b"x", b"abc\n", b"\n\r\n",
                     b"\xf6\r\n# example", self.base, self.base + b"\n\n"):
            with self.subTest(data=data):
                self.path.write_bytes(data)
                old = self.path.stat()
                self.assertEqual(hosts.status(self.path), "absent")
                self.change()
                self.assertEqual(hosts.status(self.path), "managed")
                new = self.path.stat()
                self.assertEqual((old.st_uid, old.st_gid), (new.st_uid, new.st_gid))
                self.assertEqual(stat.S_IMODE(old.st_mode), stat.S_IMODE(new.st_mode))
                self.change(False)
                self.assertEqual(self.path.read_bytes(), data)

    def test_many_install_remove_operations_do_not_accumulate_edits(self):
        rng = random.Random(163)
        for _ in range(64):
            enabled = bool(rng.getrandbits(1))
            self.change(enabled)
            now = self.path.read_bytes()
            self.assertEqual(now.count(b"s-cdn.anthropic.com"), 2 if enabled else 0)
            self.assertTrue(now.startswith(self.base))
        self.change(False)
        self.assertEqual(self.path.read_bytes(), self.base)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_foreign_lines_survive_removal_even_if_added_after_install(self):
        for base in (b"# no prior newline", self.base):
            with self.subTest(base=base):
                self.path.write_bytes(base)
                self.change()
                with self.path.open("ab") as file:
                    file.write(b"192.0.2.9 after.example\n")
                self.change(False)
                self.assertEqual(self.path.read_bytes(), base.rstrip(b"\n") + b"\n192.0.2.9 after.example\n")

    def test_comments_and_subdomains_do_not_prevent_install(self):
        original = b"# 192.0.2.41 s-cdn.anthropic.com\n127.0.0.1 test.s-cdn.anthropic.com\n"
        self.path.write_bytes(original)
        self.change()
        self.assertEqual(hosts.status(self.path), "managed")
        self.change(False)
        self.assertEqual(self.path.read_bytes(), original)

    def test_custom_mappings_and_partial_rules_are_never_claimed(self):
        for value in (b"192.0.2.4 example S-CDN.Anthropic.COM. # test\n", b"0.0.0.0 s-cdn.anthropic.com\n",
                      b":: s-cdn.anthropic.com\n", b"0.0.0.0 s-cdn.anthropic.com\n:: s-cdn.anthropic.com\n"):
            with self.subTest(mapping=value):
                self.path.write_bytes(value)
                self.assertEqual(hosts.status(self.path), "external")
                with self.assertRaises(hosts.HostsError):
                    self.change()
                self.change(False)
                self.assertEqual(self.path.read_bytes(), value)

    def test_damaged_duplicate_and_modified_blocks_fail_closed(self):
        self.change()
        original = self.path.read_bytes()
        for damaged in (original + original, original.replace(b":: ", b"127.0.0.1 "),
                        original.replace(b"0.0.0.0 ", b"unrelated\n0.0.0.0 "),
                        original.split(b":: ", 1)[0], original.split(b"0.0.0.0 ", 1)[1]):
            with self.subTest(damaged=damaged):
                self.path.write_bytes(damaged)
                for enabled in (False, True):
                    with self.assertRaises(hosts.HostsError):
                        self.change(enabled)
                    self.assertEqual(self.path.read_bytes(), damaged)

    def test_bad_encoding_huge_and_special_files_are_refused(self):
        for data in (b"a\x00b", b"# first\r# second", b"x" * (hosts.MAX_BYTES + 1)):
            self.path.write_bytes(data)
            with self.assertRaises(hosts.HostsError):
                self.change()
            self.assertEqual(self.path.read_bytes(), data)
        with self.assertRaises(hosts.HostsError):
            hosts.update(self.path.parent, enable=True, apply=True)

    def test_lock_contention_cannot_erase_the_other_writers_lock(self):
        lock = self.path.with_name(".beaconfence.lock")
        lock.write_bytes(b"another writer")
        with self.assertRaises(hosts.HostsError):
            self.change()
        self.assertEqual(lock.read_bytes(), b"another writer")
        self.assertEqual(self.path.read_bytes(), self.base)

    def test_preview_and_noop_never_create_a_temp_file(self):
        with patch("beaconfence.hosts.tempfile.mkstemp", side_effect=AssertionError):
            preview = hosts.update(self.path, enable=True)
            self.assertTrue(preview.changed)
            self.assertFalse(preview.applied)
            self.assertFalse(self.change(False).changed)
        self.assertEqual(self.path.read_bytes(), self.base)

    def test_changed_snapshot_cancels_replacement(self):
        changed = b"# other editor\n"
        original = hosts._read
        reads = 0

        def edit(path):
            nonlocal reads
            reads += 1
            if reads == 2:
                path.write_bytes(changed)
            return original(path)

        with patch.object(hosts, "_read", side_effect=edit), self.assertRaises(hosts.HostsError):
            self.change()
        self.assertEqual(self.path.read_bytes(), changed)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_disk_errors_keep_original_and_clean_temporary_files(self):
        for failure in ("os.fsync", "beaconfence.hosts._replace"):
            with self.subTest(failure=failure), patch(failure, side_effect=OSError("synthetic")):
                with self.assertRaises(OSError):
                    self.change()
                self.assertEqual(self.path.read_bytes(), self.base)
                self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_hardlink_and_symlink_are_not_replaced(self):
        other = self.path.with_name("alias")
        os.link(self.path, other)
        with self.assertRaises(hosts.HostsError):
            self.change()
        other.unlink()
        if os.name == "posix":
            other.symlink_to(self.path)
            with self.assertRaises(hosts.HostsError):
                hosts.update(other, enable=True, apply=True)
            self.assertTrue(other.is_symlink())
        self.assertEqual(self.path.read_bytes(), self.base)

    def test_real_platform_target_is_fixed_and_never_supplied_by_environment(self):
        with patch.dict(os.environ, {"SystemRoot": "fake", "BEACONFENCE_HOSTS": "fake"}):
            path = hosts.system_path()
        self.assertTrue(path.is_absolute())
        self.assertEqual(path.name, "hosts")
        self.assertNotIn("fake", str(path))
        if os.name == "posix":
            self.assertEqual(path, Path("/etc/hosts"))
        else:
            self.assertEqual(str(path).lower().split("\\")[-4:], ["system32", "drivers", "etc", "hosts"])

    def test_successful_windows_replacement_with_retained_backup_is_reported(self):
        import ctypes
        from types import SimpleNamespace

        new_file = self.path.with_name(".beaconfence-PRIVATE.tmp")
        new_file.write_bytes(b"changed")

        def replace(current, source, backup, *flags):
            os.replace(current, backup)
            os.replace(source, current)
            return 1

        fake = SimpleNamespace(ReplaceFileW=replace)
        with patch.object(hosts, "os", SimpleNamespace(name="nt")), patch.object(
            ctypes, "WinDLL", return_value=fake, create=True
        ), patch.object(Path, "unlink", side_effect=PermissionError("PRIVATE")):
            with self.assertRaisesRegex(hosts.HostsError, "applied.*backup") as failure:
                hosts._replace(self.path, new_file)
        self.assertNotIn("PRIVATE", str(failure.exception))
        self.assertEqual(self.path.read_bytes(), b"changed")
        self.assertEqual(new_file.with_suffix(".bak").read_bytes(), self.base)
