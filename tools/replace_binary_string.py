#!/usr/bin/env python3

import argparse
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("old")
    parser.add_argument("new")
    parser.add_argument("--expected-count", type=int, required=True)
    parser.add_argument("--padding", choices=("nul", "space"), required=True)
    arguments = parser.parse_args()

    old = arguments.old.encode("utf-8")
    new = arguments.new.encode("utf-8")
    if len(new) > len(old):
        raise SystemExit(
            f"replacement is longer than source ({len(new)} > {len(old)} bytes)"
        )

    contents = arguments.binary.read_bytes()
    count = contents.count(old)
    if count != arguments.expected_count:
        raise SystemExit(
            f"expected {arguments.expected_count} occurrences of {arguments.old!r}, "
            f"found {count}"
        )

    padding_byte = b"\0" if arguments.padding == "nul" else b" "
    replacement = new + padding_byte * (len(old) - len(new))
    rewritten = contents.replace(old, replacement)
    if len(rewritten) != len(contents):
        raise SystemExit("binary size changed unexpectedly")
    arguments.binary.write_bytes(rewritten)


if __name__ == "__main__":
    main()
