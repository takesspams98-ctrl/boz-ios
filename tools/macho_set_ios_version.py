#!/usr/bin/env python3

from __future__ import annotations

import argparse
import pathlib
import struct
import sys


MH_MAGIC_64 = 0xFEEDFACF
LC_VERSION_MIN_IPHONEOS = 0x25
LC_BUILD_VERSION = 0x32
PLATFORM_IOS = 2
MACH_HEADER_64 = struct.Struct("<IiiIIIII")
LOAD_COMMAND = struct.Struct("<II")


def parse_version(value: str) -> int:
    parts = value.split(".")
    if not 1 <= len(parts) <= 3:
        raise argparse.ArgumentTypeError(f"invalid version {value!r}")

    try:
        numbers = [int(part, 10) for part in parts]
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"invalid version {value!r}") from error

    numbers.extend([0] * (3 - len(numbers)))
    major, minor, patch = numbers
    if not 0 <= major <= 0xFFFF or not 0 <= minor <= 0xFF or not 0 <= patch <= 0xFF:
        raise argparse.ArgumentTypeError(f"version {value!r} cannot be encoded in Mach-O")
    return (major << 16) | (minor << 8) | patch


def format_version(value: int) -> str:
    major = value >> 16
    minor = (value >> 8) & 0xFF
    patch = value & 0xFF
    if patch:
        return f"{major}.{minor}.{patch}"
    return f"{major}.{minor}"


def find_ios_version_command(data: bytes | bytearray) -> tuple[int, str, int, int]:
    if len(data) < MACH_HEADER_64.size:
        raise ValueError("file is too small to contain a 64-bit Mach-O header")

    header = MACH_HEADER_64.unpack_from(data)
    if header[0] != MH_MAGIC_64:
        raise ValueError("expected a thin little-endian 64-bit Mach-O")

    command_count = header[4]
    command_bytes = header[5]
    command_offset = MACH_HEADER_64.size
    commands_end = command_offset + command_bytes
    if commands_end > len(data):
        raise ValueError("Mach-O load commands exceed file size")

    matches: list[tuple[int, str, int, int]] = []
    for command_index in range(command_count):
        if command_offset + LOAD_COMMAND.size > commands_end:
            raise ValueError(f"load command {command_index} is truncated")

        command, command_size = LOAD_COMMAND.unpack_from(data, command_offset)
        if command_size < LOAD_COMMAND.size or command_offset + command_size > commands_end:
            raise ValueError(f"load command {command_index} has invalid size")

        if command == LC_VERSION_MIN_IPHONEOS:
            if command_size < 16:
                raise ValueError("LC_VERSION_MIN_IPHONEOS is truncated")
            matches.append(
                (command_offset, "LC_VERSION_MIN_IPHONEOS", command_offset + 8, command_offset + 12)
            )
        elif command == LC_BUILD_VERSION:
            if command_size < 24:
                raise ValueError("LC_BUILD_VERSION is truncated")
            platform = struct.unpack_from("<I", data, command_offset + 8)[0]
            if platform == PLATFORM_IOS:
                matches.append(
                    (command_offset, "LC_BUILD_VERSION", command_offset + 12, command_offset + 16)
                )

        command_offset += command_size

    if command_offset != commands_end:
        raise ValueError(
            f"load commands end at {command_offset:#x}, expected {commands_end:#x}"
        )
    if len(matches) != 1:
        raise ValueError(f"expected exactly one iOS version load command, found {len(matches)}")
    return matches[0]


def set_ios_version(binary_path: pathlib.Path, minimum: int, sdk: int) -> None:
    if minimum > sdk:
        raise ValueError("minimum iOS version cannot exceed SDK version")

    data = bytearray(binary_path.read_bytes())
    _, command_name, minimum_offset, sdk_offset = find_ios_version_command(data)
    old_minimum = struct.unpack_from("<I", data, minimum_offset)[0]
    old_sdk = struct.unpack_from("<I", data, sdk_offset)[0]

    struct.pack_into("<I", data, minimum_offset, minimum)
    struct.pack_into("<I", data, sdk_offset, sdk)
    binary_path.write_bytes(data)

    verified = binary_path.read_bytes()
    _, verified_command, verified_minimum_offset, verified_sdk_offset = find_ios_version_command(verified)
    verified_minimum = struct.unpack_from("<I", verified, verified_minimum_offset)[0]
    verified_sdk = struct.unpack_from("<I", verified, verified_sdk_offset)[0]
    if verified_command != command_name or verified_minimum != minimum or verified_sdk != sdk:
        raise ValueError("iOS version load-command verification failed")

    print(
        f"{command_name}: min {format_version(old_minimum)} sdk {format_version(old_sdk)} -> "
        f"min {format_version(minimum)} sdk {format_version(sdk)}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Rewrite the iOS minimum and linked-SDK versions in a thin 64-bit Mach-O"
    )
    parser.add_argument("binary", type=pathlib.Path)
    parser.add_argument("--minimum", type=parse_version, required=True)
    parser.add_argument("--sdk", type=parse_version, required=True)
    args = parser.parse_args()

    set_ios_version(args.binary, args.minimum, args.sdk)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"macho_set_ios_version.py: {error}", file=sys.stderr)
        raise SystemExit(1)
