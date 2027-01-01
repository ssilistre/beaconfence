"""Check mutation coverage and failure reasons without executing recorded commands."""

import csv
import json
import re
from pathlib import Path

from .prove import GROUPS


def verify(root, groups):
    """Complement the ledger's source and output digest checks."""
    targets = (root / "hedefler").read_text(encoding="utf-8").splitlines()
    targets = {line.strip() for line in targets if line.strip() and not line.lstrip().startswith("#")}
    if not groups or targets != set(groups):
        raise ValueError("Mutation target list and runner disagree")
    with (root / "defter.tsv").open(encoding="utf-8", newline="") as ledger:
        rows = list(csv.DictReader(ledger, delimiter="\t"))
    indexed = {row["id"]: row for row in rows}
    seen = set()
    for path, (module, cases) in groups.items():
        if len(cases) < 3:
            raise ValueError(f"Expected at least three mutations for {path}")
        command = f"python3 -B -m unittest {module}"
        scope = f"{path},{module.replace('.', '/')}.py"
        for name, claim, before, after in cases:
            row = indexed.get(name)
            if not row or name in seen or before == after:
                raise ValueError(f"Missing, repeated or empty mutation: {name}")
            seen.add(name)
            if (row["komut"], row["kapsar"], row["ozellik"]) != (command, scope, claim):
                raise ValueError(f"Unexpected test or scope for {name}")
            report = (root / "kirmizi" / f"{name}.txt").read_text(encoding="utf-8")
            head, _, body = report.partition("\n---\n")
            fields = dict(line.split(": ", 1) for line in head.splitlines())
            expected = {
                "komut": command, "dosya": path, "temiz_cikis": "0", "kirmizi_cikis": "1",
                "bul": json.dumps(before, ensure_ascii=False),
                "degistir": json.dumps(after, ensure_ascii=False),
            }
            if not expected.items() <= fields.items():
                raise ValueError(f"Unexpected mutation or exit code for {name}")
            if not (re.search(r"^FAIL: test_.*\(" + re.escape(module) + r"\.", body, re.M)
                    and re.search(r"^AssertionError\b", body, re.M)
                    and re.search(r"^FAILED \(failures=[1-9][0-9]*\)\s*\Z", body, re.M)):
                raise ValueError(f"Expected a failing assertion without test errors for {name}")
    logs = {log.stem for log in (root / "kirmizi").glob("*.txt")}
    if len(rows) != len(seen) or logs != seen:
        raise ValueError("Extraneous or missing evidence")
    return len(seen)


if __name__ == "__main__":
    count = verify(Path(".claude/kanit"), GROUPS)
    print(f"Verified {count} assertion failures across {len(GROUPS)} protected files.")
