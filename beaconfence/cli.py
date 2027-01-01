"""The CLI never echoes input, filenames, raw exceptions, or resolver answers."""

import argparse
import ipaddress
import json
import sys
from pathlib import Path

from . import HOST, __version__, audit, hosts, profiles


class _Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, message):
        self.exit(2, "Invalid arguments. Run BeaconFence --help for usage.\n")


def _cache_path(value):
    if not value.strip():
        raise argparse.ArgumentTypeError("Empty cache path")
    return Path(value)


def _parser():
    parser = _Parser(
        prog="BeaconFence",
        description="Inspect local cache metadata and block a known endpoint.",
        epilog=f"Only {HOST} is targeted. The hosts rule affects all applications.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    actions = parser.add_subparsers(dest="action", metavar="COMMAND")
    read = actions.add_parser("audit", help="inspect local Claude Desktop cache metadata")
    read.add_argument("--cache", type=_cache_path, action="append", metavar="DIR",
                      help="use an explicit Cache_Data directory (repeatable)")
    output = read.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="emit aggregate JSON")
    output.add_argument("--count", action="store_true", help="print the unique beacon count")
    read.add_argument("--fail-on-findings", action="store_true",
                      help="exit 1 if at least one matching URL is present")
    state = actions.add_parser("status", help="check the local hosts file without DNS")
    state.add_argument("--json", action="store_true", help="emit the local configuration state")
    for name, verb in (("block", "add"), ("unblock", "remove")):
        edit = actions.add_parser(
            name, help=f"preview or {verb} the managed hosts block",
            description=f"Preview by default. The system-wide change affects only {HOST}.",
        )
        edit.add_argument("--apply", action="store_true",
                          help=f"{verb} the rule in the system hosts file (admin)")
    actions.add_parser("verify", help="ask the OS resolver about the target (may use DNS)")
    rules = actions.add_parser("rules", help="print static rules for manual installation")
    rules.add_argument("format", choices=("hosts", "dnsmasq"))
    return parser


def _print_report(report):
    print("BeaconFence  /  Local cache audit")
    print(f"  Readable entries        {report['scanned_entries']}")
    print(f"  Matching entries        {report['matched_entries']}")
    print(f"  Unique beacon URLs      {report['unique_beacons']}")
    print(f"  With a 2xx response     {report['with_http_2xx']}")
    print(f"  Cached script entries   {report['script_entries']}")
    print()
    print(f"  With title / page URL   {report['with_title']} / {report['with_page_url']}")
    print(f"  With a nonempty ui      {report['with_user_id']}")
    print(f"  Chat / scheduled paths  {report['chat_routes']} / {report['scheduled_routes']}")
    print(f"  Stable hex/UUID fields  {report['stable_hex_fields']}")
    for fields, count in sorted(report["field_counts"].items(), key=lambda item: int(item[0])):
        print(f"  URLs with {fields} fields      {count}")
    if report["response_days_utc"]:
        print("\n  HTTP response days (UTC)")
        for day, count in sorted(report["response_days_utc"].items()):
            print(f"  {day}              {count}")
    print("\nCached evidence is incomplete. Counts cannot establish server retention.")


def _audit(args):
    paths = args.cache if args.cache is not None else profiles.discover(include_inaccessible=True)
    report = audit.scan(paths)
    if args.json:
        print(json.dumps(report, sort_keys=True))
    elif args.count:
        print(report["unique_beacons"])
    else:
        _print_report(report)
    if report["skipped_entries"]:
        print(f"Partial scan. Skipped items: {report['skipped_entries']}.", file=sys.stderr)
    if args.fail_on_findings:
        if report["unique_beacons"]:
            return 1
        if report["skipped_entries"]:
            return 2
    return 0


def _edit(args):
    enable = args.action == "block"
    result = hosts.update(hosts.system_path(), enable=enable, apply=args.apply)
    if not args.apply:
        verb = "add" if enable else "remove"
        print(f"Preview only. Target: {HOST} (system-wide).")
        if result.changed:
            print(f"Would {verb} a managed block with these mappings:")
            print(hosts.block_text())
            print(f"To confirm, repeat {args.action} with --apply as an administrator.")
        else:
            print("No changes needed.")
    elif result.applied:
        print(f"Managed hosts rule for {HOST} {'added' if enable else 'removed'}.")
        print("Fully quit and restart affected applications to renew cached connections.")
    else:
        print(f"No change to the managed rule for {HOST} was needed.")
    return 0


def _verify():
    import socket

    try:
        answers = socket.getaddrinfo(HOST, None, type=socket.SOCK_STREAM)
        addresses = {ipaddress.ip_address(answer[4][0]) for answer in answers}
    except (OSError, ValueError):
        addresses = set()
    if not addresses:
        print("Inconclusive. No usable resolver response.", file=sys.stderr)
        return 2
    if any(not address.is_unspecified for address in addresses):
        print(f"At least one OS resolver result for {HOST} is outside the null mappings.")
        return 1
    print(f"Only null addresses returned for {HOST}. Applications may use other resolvers.")
    return 0


def main(argv=None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.action == "audit":
            return _audit(args)
        if args.action in ("block", "unblock"):
            return _edit(args)
        if args.action == "status":
            state = hosts.status(hosts.system_path())
            if args.json:
                print(json.dumps({"state": state, "host": HOST}))
            else:
                print(f"Hosts file for {HOST}: {state}. Use verify to check the OS resolver.")
            return 0
        if args.action == "verify":
            return _verify()
        if args.action == "rules":
            print(hosts.block_text() if args.format == "hosts" else f"host-record={HOST},0.0.0.0,::")
            return 0
        parser.print_help()
        return 0
    except audit.AuditError:
        print("No supported cache entries were readable. Check --cache, permissions or cache format.",
              file=sys.stderr)
    except hosts.HostsError as error:
        print(str(error), file=sys.stderr)
    except PermissionError:
        print("Access denied. System edits require administrator rights.", file=sys.stderr)
    except (OSError, ValueError):
        print("Operation failed. Check file access and current state.", file=sys.stderr)
    return 2
