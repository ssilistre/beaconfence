"""Exercise the entry point with synthetic local files and an offline resolver."""

import io
import json
import os
import socket
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from beaconfence import cli
from tests.test_acceptance import invoke


class ControlSurface(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.hosts = Path(temp.name) / "PRIVATE-PATH"
        self.original = b"# PRIVATE-COMMENT\n192.0.2.22 PRIVATE-NAME\n"
        self.hosts.write_bytes(self.original)

    def run_cli(self, *args):
        output = io.StringIO()
        errors = io.StringIO()
        with patch("beaconfence.hosts.system_path", return_value=self.hosts):
            with redirect_stdout(output), redirect_stderr(errors):
                try:
                    code = cli.main(list(args))
                except SystemExit as error:
                    code = error.code
        return code, output.getvalue(), errors.getvalue()

    def test_dry_runs_and_status_have_no_dns_or_disk_side_effects(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")):
            for action in ("block", "unblock", "status"):
                code, out, err = self.run_cli(action)
                self.assertEqual(code, 0)
                self.assertNotIn("PRIVATE-", out + err)
                self.assertIn("s-cdn.anthropic.com", out)
                if action != "status":
                    self.assertIn("Preview", out)
                self.assertEqual(self.hosts.read_bytes(), self.original)

    def test_only_explicit_apply_changes_the_hosts_file(self):
        for flag in ("--app", "--a", "-a", "--apply=false", "--hosts", "--path", "--enable"):
            with self.subTest(flag=flag):
                self.hosts.write_bytes(self.original)
                code, _, _ = self.run_cli("block", flag)
                self.assertNotEqual(code, 0)
                self.assertEqual(self.hosts.read_bytes(), self.original)
        self.hosts.write_bytes(self.original)
        self.assertEqual(self.run_cli("block", "--apply")[0], 0)
        self.assertIn(b"s-cdn.anthropic.com", self.hosts.read_bytes())
        state = self.run_cli("status", "--json")
        self.assertEqual(json.loads(state[1])["state"], "managed")
        self.assertNotIn("PRIVATE-", state[1])
        self.assertEqual(self.run_cli("unblock", "--apply")[0], 0)
        self.assertEqual(self.hosts.read_bytes(), self.original)

    def test_read_errors_and_invalid_arguments_do_not_echo_private_inputs(self):
        self.hosts.unlink()
        for args in (("block", "--apply"), ("status",), ("audit", "--cache", "PRIVATE-PATH"),
                     ("audit", "--PRIVATE-ARG"), ("PRIVATE-UNKNOWN",)):
            code, out, err = self.run_cli(*args)
            self.assertNotEqual(code, 0)
            self.assertNotIn("PRIVATE-", out + err)
            self.assertNotIn("Traceback", out + err)

    def test_unmanaged_mapping_never_returns_successful_install(self):
        self.hosts.write_bytes(b"192.0.2.11 s-cdn.anthropic.com\n")
        code, out, err = self.run_cli("block", "--apply")
        self.assertNotEqual(code, 0)
        self.assertNotIn("192.0.2.11", out + err)
        self.assertIn("unmanaged", err)

    def test_verify_checks_every_answer_and_never_opens_a_connection(self):
        for addresses, expected in ((["0.0.0.0", "::"], 0), (["0.0.0.0", "2001:db8::1"], 1),
                                    (["192.0.2.17"], 1), (["127.0.0.1"], 1), ([], 2)):
            with self.subTest(addresses=addresses):
                results = [(None, None, None, "", (addr, 443)) for addr in addresses]
                with patch("socket.getaddrinfo", return_value=results), patch(
                    "socket.create_connection", side_effect=AssertionError
                ):
                    code, out, err = self.run_cli("verify")
                self.assertEqual(code, expected)
                self.assertNotIn("192.0.2.", out + err)
        with patch("socket.getaddrinfo", side_effect=socket.gaierror("PRIVATE-DNS")):
            code, out, err = self.run_cli("verify")
        self.assertEqual(code, 2)
        self.assertNotIn("PRIVATE-", out + err)

    def test_local_rules_match_the_exact_target_only(self):
        self.assertEqual(
            self.run_cli("rules", "hosts"),
            (0, "0.0.0.0 s-cdn.anthropic.com\n:: s-cdn.anthropic.com\n", ""),
        )
        self.assertEqual(
            self.run_cli("rules", "dnsmasq"),
            (0, "host-record=s-cdn.anthropic.com,0.0.0.0,::\n", ""),
        )

    def test_portable_version_and_help(self):
        self.assertEqual(invoke("--version").stdout.strip(), "BeaconFence 0.1.0")
        self.assertIn("audit", invoke("--help").stdout)
        self.assertIn("verify", invoke("--help").stdout)
        self.assertEqual(invoke().returncode, 0)

    def test_environment_cannot_activate_an_edit(self):
        with patch.dict(os.environ, {"BEACONFENCE_APPLY": "true"}):
            code, _, _ = self.run_cli("block")
        self.assertEqual(code, 0)
        self.assertEqual(self.hosts.read_bytes(), self.original)

    def test_strict_audit_distinguishes_hits_from_incomplete_negatives(self):
        from tests.test_acceptance import simple_entry

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            args = ("audit", "--cache", str(root), "--fail-on-findings", "--count")
            (root / "0000000000000000_0").write_bytes(simple_entry("https://control.invalid/"))
            self.assertEqual(self.run_cli(*args), (0, "0\n", ""))
            (root / "0000000000000001_0").write_bytes(b"truncated")
            code, _, error = self.run_cli(*args)
            self.assertEqual(code, 2)
            self.assertIn("Partial", error)
            (root / "0000000000000002_0").write_bytes(
                simple_entry("https://s-cdn.anthropic.com/images/x.gif?ui=PRIVATE-A")
            )
            code, out, error = self.run_cli(*args)
            self.assertEqual((code, out), (1, "1\n"))
            self.assertNotIn("PRIVATE-A", error)

    def test_human_mode_with_dates_and_counts_excludes_private_data(self):
        from tests.test_acceptance import simple_entry

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "0000000000000000_0").write_bytes(
                simple_entry("https://s-cdn.anthropic.com/images/x?t=PRIVATE-TITLE&ui=PRIVATE-ID")
            )
            code, text, errors = self.run_cli("audit", "--cache", str(root))
            self.assertEqual(code, 0)
            self.assertNotIn("PRIVATE-", text + errors)
            self.assertIn("2026-07-01", text)
            self.assertIn("URLs with 2 fields", text)
            self.assertIn("incomplete", text)

    def test_auto_discovery_distinguishes_missing_and_unreadable_candidates(self):
        from tests.test_acceptance import simple_entry

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "0000000000000000_0").write_bytes(simple_entry("https://control.invalid/"))
            inaccessible = root / "PRIVATE-FILE"
            inaccessible.write_bytes(b"not a directory")
            args = ("audit", "--fail-on-findings", "--json")
            with patch("beaconfence.profiles.candidates", return_value=[root, root / "missing"]):
                code, out, errors = self.run_cli(*args)
            self.assertEqual((code, errors, json.loads(out)["skipped_entries"]), (0, "", 0))
            with patch("beaconfence.profiles.candidates", return_value=[root, inaccessible]):
                code, out, errors = self.run_cli(*args)
            self.assertEqual((code, json.loads(out)["skipped_entries"]), (2, 1))
            self.assertIn("Partial", errors)
            self.assertNotIn("PRIVATE-", out + errors)

    def test_empty_explicit_cache_is_never_the_current_directory(self):
        with patch("beaconfence.audit.scan", side_effect=AssertionError("unexpected read")):
            for invalid in ("", "  "):
                result = self.run_cli("audit", "--cache", invalid)
                self.assertEqual(result[0], 2)
                self.assertEqual(result[1], "")

    def test_lock_cleanup_failure_reports_the_actual_write_outcome(self):
        original_unlink = Path.unlink
        lock = self.hosts.with_name(".beaconfence.lock")

        def fail_lock(path, *args, **kwargs):
            if path == lock:
                raise PermissionError("PRIVATE-LOCK")
            return original_unlink(path, *args, **kwargs)

        with patch.object(Path, "unlink", fail_lock):
            code, out, err = self.run_cli("block", "--apply")
        self.assertEqual(code, 2)
        self.assertRegex(err, "applied.*lock")
        self.assertNotIn("PRIVATE-", out + err)
        self.assertIn("managed", self.run_cli("status")[1])
        self.assertTrue(lock.exists())
        lock.unlink()
        with patch.object(Path, "unlink", fail_lock), patch.object(
            cli.hosts, "_write", side_effect=cli.hosts.HostsError("Another editor changed the file.")
        ):
            code, out, err = self.run_cli("unblock", "--apply")
        self.assertEqual(code, 2)
        self.assertIn("Another editor", err)
        self.assertNotIn("applied", err)
        self.assertNotIn("PRIVATE-", out + err)
        self.assertIn("managed", self.run_cli("status")[1])
