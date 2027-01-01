"""Reproduce semantic mutation checks inside an isolated, disposable Linux checkout.

Run only after reviewing this file. Each test command is constructed locally.
No commands from prior proof files are used as input.
"""

import subprocess
import sys
from pathlib import Path

# A group is a protected file, one focused test module and independent faults.
# Each fault has an ID, a property, a unique source fragment and its replacement.
GROUPS = {
    "beaconfence/__init__.py": ("tests.test_cli", [
        ("target-parent", "The rules never block the parent domain",
         '"s-cdn.anthropic.com"', '"anthropic.com"'),
        ("target-neighbor", "The API host stays outside the policy",
         '"s-cdn.anthropic.com"', '"api.anthropic.com"'),
        ("target-wildcard", "The target is a literal, never a wildcard",
         '"s-cdn.anthropic.com"', '"*.anthropic.com"'),
    ]),
    "beaconfence/hosts.py": ("tests.test_hosts", [
        ("foreign", "Manual hosts mappings stay under their owner's control",
         "if _mapped_elsewhere(plain):\n        raise", "if False:\n        raise"),
        ("hardlink", "Reject files with more than one hard link",
         "info.st_nlink != 1", "info.st_nlink < 1"),
        ("stale-write", "Do not overwrite concurrent edits",
         "if _identity(current) != _identity(original) or latest != before:", "if False:"),
        ("rollback", "An edited block cannot be silently removed",
         "if not block_and_suffix.startswith(block):", "if False:"),
    ]),
    "beaconfence/audit.py": ("tests.test_audit", [
        ("authority", "Ignore URL lookalikes",
         "resource.netloc.lower() not in (HOST, HOST + \":443\")", "HOST not in resource.netloc.lower()"),
        ("integrity", "Reject corrupt header checksums",
         "zlib.crc32(info) != crc", "False"),
        ("dedupe", "Count a repeated URL once",
         "if token in self.seen:", "if False:"),
        ("missing", "No valid entries never counts as a clean scan",
         'if not self.counts["scanned_entries"]:', "if False:"),
    ]),
    "beaconfence/profiles.py": ("tests.test_profiles", [
        ("remote", "Refuse redirected Windows network drives",
         "drive_type not in (2, 3, 6)", "drive_type not in (2, 3, 4, 6)"),
        ("junction", "Reject Windows junctions before descent",
         "if unsafe_attributes(info) or not stat.S_ISDIR(info.st_mode):",
         "if not stat.S_ISDIR(info.st_mode):"),
        ("parent-link", "Do not follow untrusted parent directories",
         "os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK", "os.O_DIRECTORY | os.O_NONBLOCK"),
    ]),
    "beaconfence/sqlcache.py": ("tests.test_sqlcache", [
        ("sql-doomed", "Ignore rows pending deletion",
         "WHERE doomed=0 LIMIT ?", "WHERE doomed IN (0,1) LIMIT ?"),
        ("sql-sidecar", "Reject a shard with a WAL",
         '("-wal", "-shm", "-journal")', '("-shm", "-journal")'),
        ("sql-columns", "Do not authorize unrelated resource metadata",
         '"check_sum", "doomed"):', '"check_sum", "doomed", "last_used"):'),
        ("sql-integrity", "Reject mismatched key checksums",
         "if _persistent_hash(key) != key_hash & _MASK:", "if False:"),
    ]),
    "beaconfence/cli.py": ("tests.test_cli", [
        ("consent", "A preview cannot write hosts",
         "enable=enable, apply=args.apply", "enable=enable, apply=True"),
        ("abbreviation", "A shortened flag cannot authorize a write",
         "allow_abbrev=False", "allow_abbrev=True"),
        ("mixed-dns", "A mixed DNS answer cannot pass verification",
         "any(not address.is_unspecified", "all(not address.is_unspecified"),
        ("partial", "Strict audit rejects incomplete negative results",
         'if report["skipped_entries"]:\n            return 2', 'if report["skipped_entries"]:\n            return 0'),
        ("discovery", "Automatic scans report inaccessible profiles",
         "profiles.discover(include_inaccessible=True)", "profiles.discover(include_inaccessible=False)"),
    ]),
    "extension/manifest.json": ("tests.test_extension", [
        ("permission", "The extension cannot read tabs",
         '["declarativeNetRequest"]', '["declarativeNetRequest", "tabs"]'),
        ("enabled", "Enable static filtering at install",
         '"enabled": true', '"enabled": false'),
        ("site-access", "No permission to read all sites",
         '"manifest_version": 3,', '"manifest_version": 3, "host_permissions": ["<all_urls>"],'),
    ]),
    "extension/rules.json": ("tests.test_extension", [
        ("navigation", "Include top-level requests",
         '["main_frame"]', '["sub_frame"]'),
        ("action", "Navigation requests must be blocked",
         '"id": 2,\n    "action": { "type": "block" }',
         '"id": 2,\n    "action": { "type": "allow" }'),
        ("case", "Block case variants of the host",
         '"isUrlFilterCaseSensitive": false,', '"isUrlFilterCaseSensitive": true,'),
    ]),
    "tools/build.py": ("tests.test_build", [
        ("package-input", "Reject hard-linked input files",
         "source.stat().st_nlink != 1", "source.stat().st_nlink < 1"),
        ("package-links", "Do not follow hard links when building",
         "target.stat().st_nlink != 1", "target.stat().st_nlink < 1"),
        ("package-extras", "Reject unlisted files in the output directory",
         "any(p.name not in outputs for p in destination.iterdir())", "False"),
        ("package-allowlist", "Never include project tooling in the installed extension",
         '"popup.css",', '"popup.css", "../tools/build.py",'),
    ]),
}


def proof(*args):
    subprocess.run([sys.executable, "-B", ".claude/kanit.py", *args], check=True)


def run(selected):
    if selected and not selected <= GROUPS.keys():
        raise SystemExit("Specify an exact protected path, or omit paths to run all checks.")
    for path, (module, cases) in GROUPS.items():
        if selected and path not in selected:
            continue
        tests = module.replace(".", "/") + ".py"
        for identifier, claim, before, after in cases:
            if Path(path).read_text(encoding="utf-8").count(before) != 1:
                raise SystemExit(f"Update the mutation for {identifier} to match a unique expression.")
            proof("ekle", identifier, "--ozellik", claim, "--kapsar", f"{path},{tests}",
                  "--komut", f"python3 -B -m unittest {module}")
            proof("kanitla", identifier, "--dosya", path, "--bul", before, "--degistir", after)
    if not selected:
        proof("durum")


if __name__ == "__main__":
    run(set(sys.argv[1:]))
