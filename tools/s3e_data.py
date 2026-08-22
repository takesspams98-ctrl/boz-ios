#!/usr/bin/env python3
"""Inspect and re-encrypt Marmalade's embedded __S3E_DATA."""

from __future__ import annotations

import argparse
import pathlib
import struct
import sys
from dataclasses import dataclass


MACHO_64_MAGIC = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
MACH_HEADER_64_SIZE = 32
SEGMENT_COMMAND_64_SIZE = 72
SECTION_64_SIZE = 80


@dataclass(frozen=True)
class Section:
    segment: str
    name: str
    address: int
    size: int
    file_offset: int


def checked_slice(blob: bytes | bytearray, offset: int, size: int, label: str) -> bytes:
    end = offset + size
    if offset < 0 or size < 0 or end > len(blob):
        raise ValueError(
            f"{label} range 0x{offset:x}:0x{end:x} exceeds file size 0x{len(blob):x}"
        )
    return bytes(blob[offset:end])


def decode_name(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("ascii")


def parse_sections(blob: bytes) -> dict[tuple[str, str], Section]:
    if len(blob) < MACH_HEADER_64_SIZE:
        raise ValueError("file is smaller than a Mach-O 64-bit header")
    magic, _, _, _, command_count, command_bytes, _, _ = struct.unpack_from(
        "<8I", blob, 0
    )
    if magic != MACHO_64_MAGIC:
        raise ValueError(f"unexpected Mach-O magic 0x{magic:08x}")

    commands_end = MACH_HEADER_64_SIZE + command_bytes
    if commands_end > len(blob):
        raise ValueError("Mach-O load commands exceed the file")

    sections: dict[tuple[str, str], Section] = {}
    command_offset = MACH_HEADER_64_SIZE
    for _ in range(command_count):
        if command_offset + 8 > commands_end:
            raise ValueError("truncated Mach-O load command")
        command, command_size = struct.unpack_from("<II", blob, command_offset)
        if command_size < 8 or command_offset + command_size > commands_end:
            raise ValueError("invalid Mach-O load command size")

        if command == LC_SEGMENT_64:
            if command_size < SEGMENT_COMMAND_64_SIZE:
                raise ValueError("truncated LC_SEGMENT_64 command")
            segment_fields = struct.unpack_from(
                "<II16sQQQQiiII", blob, command_offset
            )
            section_count = segment_fields[9]
            expected_size = SEGMENT_COMMAND_64_SIZE + section_count * SECTION_64_SIZE
            if command_size < expected_size:
                raise ValueError("LC_SEGMENT_64 does not contain all declared sections")

            section_offset = command_offset + SEGMENT_COMMAND_64_SIZE
            for _ in range(section_count):
                section_name_raw, segment_name_raw, address, size, file_offset = (
                    struct.unpack_from("<16s16sQQI", blob, section_offset)
                )
                section = Section(
                    segment=decode_name(segment_name_raw),
                    name=decode_name(section_name_raw),
                    address=address,
                    size=size,
                    file_offset=file_offset,
                )
                key = (section.segment, section.name)
                if key in sections:
                    raise ValueError(f"duplicate section {section.segment},{section.name}")
                sections[key] = section
                section_offset += SECTION_64_SIZE

        command_offset += command_size

    return sections


def require_section(
    sections: dict[tuple[str, str], Section], segment: str, name: str
) -> Section:
    try:
        return sections[(segment, name)]
    except KeyError as error:
        raise ValueError(f"missing section {segment},{name}") from error


def calculate_code_seed(blob: bytes, sections: dict[tuple[str, str], Section]) -> int:
    text = require_section(sections, "__TEXT", "__text")
    s3e_code = require_section(sections, "__TEXT", "__symbolstub1")
    if s3e_code.address < text.address:
        raise ValueError("__symbolstub1 precedes __text")
    hashed_size = s3e_code.address + s3e_code.size - text.address
    hashed_bytes = checked_slice(blob, text.file_offset, hashed_size, "S3E code hash")

    value = 1234
    for byte in hashed_bytes:
        value = (byte + 31 * value) & 0xFFFFFFFF
    return value


def decode_s3e_data(encrypted: bytes, seed: int) -> bytes:
    decoded = bytearray(len(encrypted))
    value = seed & 0xFFFFFFFF
    for index, byte in enumerate(encrypted):
        decoded[index] = byte ^ ((value >> 8) & 0xFF)
        value = (52845 * (byte + (value & 0xFFFF)) + 22719) & 0xFFFFFFFF
    return bytes(decoded)


def encode_s3e_data(plaintext: bytes, seed: int) -> bytes:
    encrypted = bytearray(len(plaintext))
    value = seed & 0xFFFFFFFF
    for index, byte in enumerate(plaintext):
        encoded = byte ^ ((value >> 8) & 0xFF)
        encrypted[index] = encoded
        value = (52845 * (encoded + (value & 0xFFFF)) + 22719) & 0xFFFFFFFF
    return bytes(encrypted)


def parse_seed(value: str) -> int:
    try:
        parsed = int(value, 0)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"invalid seed {value!r}") from error
    if parsed < 0 or parsed > 0xFFFFFFFF:
        raise argparse.ArgumentTypeError("seed must fit in uint32")
    return parsed


def main() -> int:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)

    get_seed = commands.add_parser("get-seed")
    get_seed.add_argument("binary", type=pathlib.Path)

    reencrypt = commands.add_parser("reencrypt")
    reencrypt.add_argument("binary", type=pathlib.Path)
    reencrypt.add_argument("--old-seed", type=parse_seed, required=True)
    args = parser.parse_args()

    blob = args.binary.read_bytes()
    sections = parse_sections(blob)
    current_seed = calculate_code_seed(blob, sections)

    if args.command == "get-seed":
        print(f"0x{current_seed:08x}")
        return 0

    s3e_data = require_section(sections, "__S3E_DATA", "s3e_data")
    encrypted = checked_slice(
        blob, s3e_data.file_offset, s3e_data.size, "encrypted __S3E_DATA"
    )
    plaintext = decode_s3e_data(encrypted, args.old_seed)
    reencrypted = encode_s3e_data(plaintext, current_seed)

    rewritten = bytearray(blob)
    data_end = s3e_data.file_offset + s3e_data.size
    rewritten[s3e_data.file_offset:data_end] = reencrypted
    args.binary.write_bytes(rewritten)

    print(
        f"re-encrypted {s3e_data.size} __S3E_DATA bytes: "
        f"0x{args.old_seed:08x} -> 0x{current_seed:08x}"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"s3e_data.py: {error}", file=sys.stderr)
        raise SystemExit(1)
