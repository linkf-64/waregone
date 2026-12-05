"""Plug-in CLI commands. Each module here defines `register(subparsers)`.

Example module (waregone/commands/example.py):

    def register(sub):
        p = sub.add_parser("example", help="...")
        p.add_argument("path")
        p.set_defaults(fn=run)

    def run(args) -> int:   # return the process exit code
        ...
        return 0

Modules must import optional dependencies lazily (inside `run`) or raise ImportError
at import time; cli.py then skips the module and prints a note.
"""
