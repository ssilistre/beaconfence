"""Quick static checks. These are review aids, not a general security scanner."""

import ast
import re
import subprocess
from pathlib import Path


def git(*args):
    return subprocess.check_output(["git", *args]).decode("utf-8", "surrogateescape")


def files(*args):
    return set(git(*args, "-z").split("\0")) - {""}


def changed_paths():
    untracked = files("ls-files", "--others", "--exclude-standard")
    for base in ("origin/main", "main", "HEAD"):
        result = subprocess.run(["git", "merge-base", "HEAD", base], capture_output=True, text=True)
        if result.returncode == 0:
            return untracked | files("diff", "--name-only", "--diff-filter=ACMR", result.stdout.strip())
    return untracked | files("ls-files", "--cached")


def main():
    tracked = files("ls-files", "--cached", "--others", "--exclude-standard")
    changed = changed_paths()
    violations = []
    lint = []
    parsed = 0
    for name in sorted(tracked):
        path = Path(name)
        if path.is_symlink():
            violations.append("unexpected symlink")
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() in {".har", ".pem", ".key", ".pcap", ".pcapng", ".log"} or re.fullmatch(
            r"(?:[0-9a-f]{16}_[01]|sqldb[0-9]+(?:-wal|-shm|-journal)?|data_[0-9]+|.*\.sqlite.*|hosts|\.env)",
            path.name, re.I,
        ):
            violations.append("private file pattern")
            continue
        data = path.read_bytes()
        if re.search(rb"^(?:<{7}(?: |$)|={7}\r?$|>{7}(?: |$)|\|{7} )", data, flags=re.M):
            violations.append("merge conflict")
        if path.suffix != ".py":
            continue
        parsed += 1
        compile(data, name, "exec")
        if name in changed:
            lint.append(name)
        if not name.startswith("beaconfence/"):
            continue
        tree = ast.parse(data, filename=name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [item.name for item in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [node.module or ""]
            else:
                continue
            for module in modules:
                if module.split(".")[0] in {"http", "requests", "subprocess", "ftplib", "httpx",
                                             "smtplib", "webbrowser", "ssl", "aiohttp"}:
                    violations.append("unsafe runtime import")
                if module.startswith("urllib.") and module != "urllib.parse":
                    violations.append("network-capable URL module")
                if module == "socket" and path.name != "cli.py":
                    violations.append("DNS outside the CLI")
    print(f"Python syntax: {parsed} files. Rules and conflict markers: {len(violations)} violations.")
    if violations:
        raise SystemExit(", ".join(sorted(set(violations))))
    if lint:
        result = subprocess.run(["ruff", "check", "--", *lint])
        if result.returncode:
            raise SystemExit(result.returncode)
    print(f"Changed Python files checked: {len(lint)}")


if __name__ == "__main__":
    main()
