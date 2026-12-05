"""Detection commands: `update` (download signatures)."""
from __future__ import annotations

import json
import sys
from pathlib import Path


def register(sub) -> None:
    p = sub.add_parser("update", help="download hash lists and YARA rules into $WAREGONE_HOME/signatures")
    p.add_argument("--dest", help="signature folder (default: $WAREGONE_HOME/signatures)")
    p.add_argument("--source", action="append", default=None, metavar="SRC",
                   help="source, e.g. hashes:URL, yara-zip:URL, yara:URL (repeatable; "
                        "default: $WAREGONE_HOME/sources.txt or built-in list)")
    p.add_argument("--json", action="store_true", help="print the result as JSON")
    p.set_defaults(fn=run_update)


def run_update(args) -> int:
    from ..detect.updates import update_signatures

    say = (lambda m: None) if args.json else (lambda m: print(m))
    res = update_signatures(Path(args.dest) if args.dest else None, args.source, say)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        for e in res["errors"]:
            print(f"warning: {e}", file=sys.stderr)
    return 1 if res["errors"] and not (res["rules"] or res["hashes"]) else 0
