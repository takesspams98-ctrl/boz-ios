#!/usr/bin/env python3

import argparse
import struct
from pathlib import Path


MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0xC
DYLIB_LOAD_COMMANDS = {
    LC_LOAD_DYLIB,
    0x18 | 0x80000000,  # LC_LOAD_WEAK_DYLIB
    0x1F | 0x80000000,  # LC_REEXPORT_DYLIB
    0x20,               # LC_LAZY_LOAD_DYLIB
    0x23 | 0x80000000,  # LC_LOAD_UPWARD_DYLIB
}
MACH_HEADER_64 = struct.Struct("<IiiIIIII")
LOAD_COMMAND = struct.Struct("<II")
DYLIB_COMMAND = struct.Struct("<IIIIII")
SEGMENT_COMMAND_64 = struct.Struct("<II16sQQQQiiII")
SECTION_64 = struct.Struct("<16s16sQQIIIIIIII")


def align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def read_c_string(data: bytes, offset: int, end: int) -> str:
    terminator = data.find(b"\0", offset, end)
    if terminator < 0:
        raise ValueError("unterminated Mach-O load-command string")
    return data[offset:terminator].decode("utf-8")


def add_dylib(binary_path: Path, dylib_path: str) -> bool:
    data = bytearray(binary_path.read_bytes())
    if len(data) < MACH_HEADER_64.size:
        raise ValueError("file is too small to contain a 64-bit Mach-O header")

    header = list(MACH_HEADER_64.unpack_from(data))
    if header[0] != MH_MAGIC_64:
        raise ValueError("expected a thin little-endian 64-bit Mach-O")

    command_offset = MACH_HEADER_64.size
    first_section_offset = len(data)
    existing_dylibs = set()

    for command_index in range(header[4]):
        if command_offset + LOAD_COMMAND.size > len(data):
            raise ValueError(f"load command {command_index} is truncated")
        command, command_size = LOAD_COMMAND.unpack_from(data, command_offset)
        if command_size < LOAD_COMMAND.size or command_size % 8 != 0:
            raise ValueError(f"load command {command_index} has invalid size")
        command_end = command_offset + command_size
        if command_end > len(data):
            raise ValueError(f"load command {command_index} exceeds file size")

        if command in DYLIB_LOAD_COMMANDS:
            if command_size < DYLIB_COMMAND.size:
                raise ValueError(f"dylib load command {command_index} is truncated")
            name_offset = struct.unpack_from("<I", data, command_offset + 8)[0]
            if name_offset < DYLIB_COMMAND.size or name_offset >= command_size:
                raise ValueError(f"dylib load command {command_index} has invalid name offset")
            existing_dylibs.add(
                read_c_string(data, command_offset + name_offset, command_end)
            )

        if command == LC_SEGMENT_64:
            if command_size < SEGMENT_COMMAND_64.size:
                raise ValueError(f"segment load command {command_index} is truncated")
            segment = SEGMENT_COMMAND_64.unpack_from(data, command_offset)
            section_count = segment[9]
            expected_size = SEGMENT_COMMAND_64.size + section_count * SECTION_64.size
            if expected_size > command_size:
                raise ValueError(f"segment load command {command_index} has truncated sections")
            section_offset = command_offset + SEGMENT_COMMAND_64.size
            for _ in range(section_count):
                section = SECTION_64.unpack_from(data, section_offset)
                file_offset = section[4]
                if file_offset:
                    first_section_offset = min(first_section_offset, file_offset)
                section_offset += SECTION_64.size

        command_offset = command_end

    expected_end = MACH_HEADER_64.size + header[5]
    if command_offset != expected_end:
        raise ValueError(
            f"load commands end at {command_offset:#x}, expected {expected_end:#x}"
        )

    if dylib_path in existing_dylibs:
        return False

    encoded_path = dylib_path.encode("utf-8") + b"\0"
    command_size = align(DYLIB_COMMAND.size + len(encoded_path), 8)
    new_command = bytearray(command_size)
    DYLIB_COMMAND.pack_into(
        new_command, 0, LC_LOAD_DYLIB, command_size, DYLIB_COMMAND.size, 0, 0, 0
    )
    new_command[DYLIB_COMMAND.size:DYLIB_COMMAND.size + len(encoded_path)] = encoded_path

    new_command_end = command_offset + command_size
    if new_command_end > first_section_offset:
        raise ValueError(
            "not enough load-command padding before the first Mach-O section"
        )
    if any(data[command_offset:new_command_end]):
        raise ValueError("Mach-O load-command padding is not empty")

    data[command_offset:new_command_end] = new_command
    header[4] += 1
    header[5] += command_size
    MACH_HEADER_64.pack_into(data, 0, *header)
    binary_path.write_bytes(data)
    return True


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Add one LC_LOAD_DYLIB command to a padded thin arm64 Mach-O"
    )
    parser.add_argument("binary", type=Path)
    parser.add_argument("dylib_path")
    args = parser.parse_args()

    changed = add_dylib(args.binary, args.dylib_path)
    action = "added" if changed else "already present"
    print(f"{action}: {args.dylib_path}")


if __name__ == "__main__":
    main()
