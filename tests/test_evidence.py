"""The CI evidence check must reject omissions and unrelated failures."""

import json
import tempfile
import unittest
from pathlib import Path

from tools.check_evidence import verify


class Evidence(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.logs = self.root / "kirmizi"
        self.logs.mkdir()
        (self.root / "hedefler").write_text("example.py\n", encoding="utf-8")
        self.cases = [
            ("one", "Positive", "> 0", ">= 0"),
            ("two", "Maximum", "< 10", "<= 10"),
            ("three", "Default", "value = 1", "value = 2"),
        ]
        self.groups = {"example.py": ("tests.test_example", self.cases)}
        command = "python3 -B -m unittest tests.test_example"
        ledger = "id\tozellik\tkapsar\tkomut\thash\tzaman\tcommit\n"
        for name, claim, before, after in self.cases:
            ledger += f"{name}\t{claim}\texample.py,tests/test_example.py\t{command}\t123\tdate\tcommit\n"
            (self.logs / f"{name}.txt").write_text(
                f"komut: {command}\ndosya: example.py\nbul: {json.dumps(before)}\n"
                f"degistir: {json.dumps(after)}\ntemiz_cikis: 0\nkirmizi_cikis: 1\n---\n"
                "FAIL: test_limit (tests.test_example.Example.test_limit)\n"
                "AssertionError: 1 != 2\nRan 1 test in 0.001s\nFAILED (failures=1)\n",
                encoding="utf-8",
            )
        self.ledger = self.root / "defter.tsv"
        self.ledger.write_text(ledger, encoding="utf-8")

    def test_complete_manifest_and_captured_assertions(self):
        self.assertEqual(verify(self.root, self.groups), 3)

    def test_omitted_or_duplicate_case_fails_even_with_valid_remaining_files(self):
        lines = self.ledger.read_text(encoding="utf-8").splitlines()
        for bad in (lines[:-1], lines + lines[-1:]):
            self.ledger.write_text("\n".join(bad) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify(self.root, self.groups)

    def test_evidence_requires_the_configured_change_and_an_assertion_failure(self):
        path = self.logs / "one.txt"
        original = path.read_text(encoding="utf-8")
        for token, substitute in (
            ("AssertionError", "StopIteration"),
            ("failures=1", "errors=1"),
            ("FAIL: test_limit", "ERROR: test_limit"),
            ("kirmizi_cikis: 1", "kirmizi_cikis: timeout"),
            ("tests.test_example", "tests.test_wrong"),
            (">= 0", ">= 1"),
            ("temiz_cikis: 0", "temiz_cikis: 1"),
        ):
            with self.subTest(token=token):
                path.write_text(original.replace(token, substitute), encoding="utf-8")
                with self.assertRaises(ValueError):
                    verify(self.root, self.groups)

    def test_uncovered_targets_and_insufficient_cases_fail(self):
        (self.root / "hedefler").write_text("example.py\nother.py\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            verify(self.root, self.groups)
        (self.root / "hedefler").write_text("example.py\n", encoding="utf-8")
        self.cases.pop()
        self.ledger.write_text("\n".join(self.ledger.read_text(encoding="utf-8").splitlines()[:-1]),
                               encoding="utf-8")
        (self.logs / "three.txt").unlink()
        with self.assertRaises(ValueError):
            verify(self.root, self.groups)
