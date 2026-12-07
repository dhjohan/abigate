"""abigate - static pre-release compatibility gate for Linux artifacts.

This package is a thin launcher: each platform wheel carries the matching
musl-static abigate binary in ``abigate/_bin/`` and every invocation
``exec``-replaces this process with it, so the tool's 0/1/2 exit codes and
signal behavior reach the caller untouched.
"""

__version__ = "0.1.0-alpha.3"