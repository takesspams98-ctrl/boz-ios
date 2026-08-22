#!/usr/bin/env python3

import argparse
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("offset", type=lambda value: int(value, 0))
    parser.add_argument("expected_hex")
    parser.add_argument("replacement_hex")
    arguments = parser.parse_args()

    expected = bytes.fromhex(arguments.expected_hex)
    replacement = bytes.fromhex(arguments.replacement_hex)
    if len(expected) != len(replacement):
        raise SystemExit("expected and replacement byte sequences must have equal length")

    contents = bytearray(arguments.binary.read_bytes())
    end = arguments.offset + len(expected)
    if arguments.offset < 0 or end > len(contents):
        raise SystemExit("patch range is outside the binary")
    actual = bytes(contents[arguments.offset:end])
    if actual != expected:
        raise SystemExit(
            f"unexpected bytes at {arguments.offset:#x}: "
            f"got {actual.hex()}, expected {expected.hex()}"
        )
    contents[arguments.offset:end] = replacement
    arguments.binary.write_bytes(contents)


if __name__ == "__main__":
    main()
