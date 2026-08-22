#!/usr/bin/env python3

import argparse
import struct
from pathlib import Path


LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_SPLIT_INFO = 0x1E
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_DYLIB_CODE_SIGN_DRS = 0x2B
LC_LINKER_OPTIMIZATION_HINT = 0x2E
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_MAIN = 0x80000028
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_NOTE = 0x31

MH_MAGIC_64 = 0xFEEDFACF
VM_PROT_READ = 0x1
VM_PROT_WRITE = 0x2
PAGE_SIZE = 0x4000
N_TYPE = 0x0E
N_SECT = 0x0E


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def fixed_name(value: str) -> bytes:
    encoded = value.encode("ascii")
    if len(encoded) > 16:
        raise ValueError(f"Mach-O name is too long: {value}")
    return encoded + b"\0" * (16 - len(encoded))


def read_uleb(data: bytes, offset: int, end: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while offset < end and shift < 64:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte & 0x80 == 0:
            return value, offset
        shift += 7
    raise ValueError("truncated ULEB128")


def encode_uleb(value: int) -> bytes:
    output = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            byte |= 0x80
        output.append(byte)
        if not value:
            return bytes(output)


def skip_cstring(data: bytes, offset: int, end: int) -> int:
    terminator = data.find(b"\0", offset, end)
    if terminator < 0:
        raise ValueError("unterminated bind symbol")
    return terminator + 1


def transform_rebase_stream(
    stream: bytes,
    old_segments: list[dict],
    segment_mapping: dict[int, tuple[int, int]],
) -> bytes:
    output = bytearray()
    offset = 0
    while offset < len(stream):
        start = offset
        value = stream[offset]
        offset += 1
        opcode = value & 0xF0
        immediate = value & 0x0F
        if opcode in (0x00, 0x10, 0x40, 0x50):
            output.extend(stream[start:offset])
        elif opcode == 0x20:
            old_segment_offset, offset = read_uleb(stream, offset, len(stream))
            if immediate not in segment_mapping:
                raise ValueError("rebase stream references an unknown segment")
            new_segment_index, new_segment_vm = segment_mapping[immediate]
            location_vm = old_segments[immediate]["vmaddr"] + old_segment_offset
            output.append(opcode | new_segment_index)
            output.extend(encode_uleb(location_vm - new_segment_vm))
        elif opcode in (0x30, 0x60, 0x70):
            _, offset = read_uleb(stream, offset, len(stream))
            output.extend(stream[start:offset])
        elif opcode == 0x80:
            _, offset = read_uleb(stream, offset, len(stream))
            _, offset = read_uleb(stream, offset, len(stream))
            output.extend(stream[start:offset])
        else:
            raise ValueError(f"unsupported rebase opcode 0x{opcode:02x}")
    return bytes(output)


def transform_bind_stream(
    stream: bytes,
    old_segments: list[dict],
    segment_mapping: dict[int, tuple[int, int]],
) -> bytes:
    output = bytearray()
    offset = 0
    while offset < len(stream):
        start = offset
        value = stream[offset]
        offset += 1
        opcode = value & 0xF0
        immediate = value & 0x0F
        if opcode in (0x00, 0x10, 0x30, 0x50, 0x90, 0xB0):
            output.extend(stream[start:offset])
        elif opcode in (0x20, 0x60, 0x80, 0xA0):
            _, offset = read_uleb(stream, offset, len(stream))
            output.extend(stream[start:offset])
        elif opcode == 0x40:
            offset = skip_cstring(stream, offset, len(stream))
            output.extend(stream[start:offset])
        elif opcode == 0x70:
            old_segment_offset, offset = read_uleb(stream, offset, len(stream))
            if immediate not in segment_mapping:
                raise ValueError("bind stream references an unknown segment")
            new_segment_index, new_segment_vm = segment_mapping[immediate]
            location_vm = old_segments[immediate]["vmaddr"] + old_segment_offset
            output.append(opcode | new_segment_index)
            output.extend(encode_uleb(location_vm - new_segment_vm))
        elif opcode == 0xC0:
            _, offset = read_uleb(stream, offset, len(stream))
            _, offset = read_uleb(stream, offset, len(stream))
            output.extend(stream[start:offset])
        elif opcode == 0xD0:
            raise ValueError("threaded bind opcodes are unsupported for this legacy image")
        else:
            raise ValueError(f"unsupported bind opcode 0x{opcode:02x}")
    return bytes(output)


def parse_macho(data: bytes) -> tuple[tuple, list[dict], list[dict]]:
    if len(data) < 32:
        raise ValueError("Mach-O is truncated")
    header = struct.unpack_from("<8I", data, 0)
    if header[0] != MH_MAGIC_64:
        raise ValueError("expected a thin little-endian 64-bit Mach-O")
    commands_end = 32 + header[5]
    if commands_end > len(data):
        raise ValueError("load commands extend beyond the file")

    commands = []
    segments = []
    offset = 32
    section_ordinal = 1
    for command_index in range(header[4]):
        command, command_size = struct.unpack_from("<II", data, offset)
        if command_size < 8 or offset + command_size > commands_end:
            raise ValueError("invalid load command")
        record = {
            "index": command_index,
            "command": command,
            "offset": offset,
            "size": command_size,
            "bytes": bytearray(data[offset : offset + command_size]),
        }
        commands.append(record)
        if command == LC_SEGMENT_64:
            (
                _,
                _,
                raw_name,
                vmaddr,
                vmsize,
                fileoff,
                filesize,
                maxprot,
                initprot,
                nsects,
                flags,
            ) = struct.unpack_from("<II16sQQQQiiII", data, offset)
            sections = []
            section_offset = offset + 72
            for _ in range(nsects):
                section_bytes = bytearray(data[section_offset : section_offset + 80])
                sectname, segname, address, size = struct.unpack_from(
                    "<16s16sQQ", section_bytes, 0
                )
                file_offset, alignment, relocation_offset, relocation_count, section_flags = (
                    struct.unpack_from("<IIIII", section_bytes, 48)
                )
                sections.append(
                    {
                        "bytes": section_bytes,
                        "sectname": sectname.rstrip(b"\0").decode("ascii"),
                        "segname": segname.rstrip(b"\0").decode("ascii"),
                        "addr": address,
                        "size": size,
                        "offset": file_offset,
                        "align": alignment,
                        "reloff": relocation_offset,
                        "nreloc": relocation_count,
                        "flags": section_flags,
                        "old_ordinal": section_ordinal,
                    }
                )
                section_ordinal += 1
                section_offset += 80
            segment = {
                **record,
                "name": raw_name.rstrip(b"\0").decode("ascii"),
                "vmaddr": vmaddr,
                "vmsize": vmsize,
                "fileoff": fileoff,
                "filesize": filesize,
                "maxprot": maxprot,
                "initprot": initprot,
                "nsects": nsects,
                "flags": flags,
                "sections": sections,
                "old_segment_index": len(segments),
            }
            segments.append(segment)
        offset += command_size
    return header, commands, segments


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mach_o", type=Path)
    arguments = parser.parse_args()

    original = arguments.mach_o.read_bytes()
    header, commands, segments = parse_macho(original)
    by_name = {segment["name"]: segment for segment in segments}
    if set(by_name) != {"__TEXT", "__DATA", "__DATA_CONST", "__LINKEDIT"}:
        raise SystemExit(f"unexpected segment set: {sorted(by_name)}")
    if [segment["name"] for segment in segments] != [
        "__TEXT",
        "__DATA",
        "__DATA_CONST",
        "__LINKEDIT",
    ]:
        raise SystemExit("expected the original cache segment order")

    text = by_name["__TEXT"]
    data_segment = by_name["__DATA"]
    data_const = by_name["__DATA_CONST"]
    old_linkedit = by_name["__LINKEDIT"]
    if text["vmaddr"] % PAGE_SIZE != 0 or text["fileoff"] != 0:
        raise SystemExit("__TEXT must already have a page-aligned standalone base")
    if any(section["nreloc"] for segment in segments for section in segment["sections"]):
        raise SystemExit("section relocations are not supported")

    data_vmaddr = min(data_segment["vmaddr"], data_const["vmaddr"])
    data_vmaddr &= ~(PAGE_SIZE - 1)
    data_end = max(
        data_segment["vmaddr"] + data_segment["vmsize"],
        data_const["vmaddr"] + data_const["vmsize"],
    )
    data_vmsize = align_up(data_end - data_vmaddr, PAGE_SIZE)
    data_fileoff = align_up(text["filesize"], PAGE_SIZE)
    data_filesize = data_vmsize
    linkedit_fileoff = data_fileoff + data_filesize
    linkedit_vmaddr = align_up(data_vmaddr + data_vmsize, PAGE_SIZE)

    file_mappings = []
    file_mappings.append(
        (text["fileoff"], text["fileoff"] + text["filesize"], 0)
    )
    for old_data in (data_const, data_segment):
        destination = data_fileoff + old_data["vmaddr"] - data_vmaddr
        file_mappings.append(
            (
                old_data["fileoff"],
                old_data["fileoff"] + old_data["filesize"],
                destination,
            )
        )
    file_mappings.append(
        (
            old_linkedit["fileoff"],
            old_linkedit["fileoff"] + old_linkedit["filesize"],
            linkedit_fileoff,
        )
    )

    def translate_file_offset(value: int) -> int:
        if value == 0:
            return 0
        for old_start, old_end, new_start in file_mappings:
            if old_start <= value < old_end:
                return new_start + value - old_start
        raise ValueError(f"file offset 0x{value:x} is outside mapped segments")

    text_command = bytearray(text["bytes"])
    merged_sections = sorted(
        data_const["sections"] + data_segment["sections"], key=lambda item: item["addr"]
    )
    section_mapping = {}
    new_ordinal = 1
    for section in text["sections"]:
        section_mapping[section["old_ordinal"]] = new_ordinal
        new_ordinal += 1
    for section in merged_sections:
        section_mapping[section["old_ordinal"]] = new_ordinal
        new_ordinal += 1

    merged_command_size = 72 + len(merged_sections) * 80
    merged_command = bytearray(merged_command_size)
    struct.pack_into(
        "<II16sQQQQiiII",
        merged_command,
        0,
        LC_SEGMENT_64,
        merged_command_size,
        fixed_name("__DATA"),
        data_vmaddr,
        data_vmsize,
        data_fileoff,
        data_filesize,
        VM_PROT_READ | VM_PROT_WRITE,
        VM_PROT_READ | VM_PROT_WRITE,
        len(merged_sections),
        0,
    )
    for index, section in enumerate(merged_sections):
        section_bytes = bytearray(section["bytes"])
        section_bytes[16:32] = fixed_name("__DATA")
        if section["offset"]:
            struct.pack_into(
                "<I",
                section_bytes,
                48,
                data_fileoff + section["addr"] - data_vmaddr,
            )
        if section["reloff"]:
            struct.pack_into(
                "<I", section_bytes, 56, translate_file_offset(section["reloff"])
            )
        start = 72 + index * 80
        merged_command[start : start + 80] = section_bytes

    linkedit_command = bytearray(old_linkedit["bytes"])
    struct.pack_into("<Q", linkedit_command, 24, linkedit_vmaddr)
    struct.pack_into("<Q", linkedit_command, 40, linkedit_fileoff)

    non_segment_commands = [
        bytearray(command["bytes"])
        for command in commands
        if command["command"] != LC_SEGMENT_64
    ]
    new_commands = [text_command, merged_command, linkedit_command] + non_segment_commands
    new_ncmds = header[4] - 1
    new_sizeofcmds = sum(len(command) for command in new_commands)
    if new_ncmds != len(new_commands):
        raise SystemExit("unexpected load-command count after merging segments")
    if 32 + new_sizeofcmds > min(section["offset"] for section in text["sections"]):
        raise SystemExit("merged load commands overlap __TEXT content")

    initial_size = linkedit_fileoff + old_linkedit["filesize"]
    rewritten = bytearray(initial_size)
    rewritten[0 : text["filesize"]] = original[0 : text["filesize"]]
    for old_data in (data_const, data_segment):
        destination = data_fileoff + old_data["vmaddr"] - data_vmaddr
        rewritten[destination : destination + old_data["filesize"]] = original[
            old_data["fileoff"] : old_data["fileoff"] + old_data["filesize"]
        ]
    rewritten[linkedit_fileoff : linkedit_fileoff + old_linkedit["filesize"]] = (
        original[
            old_linkedit["fileoff"] : old_linkedit["fileoff"]
            + old_linkedit["filesize"]
        ]
    )

    new_header = list(header)
    new_header[4] = new_ncmds
    new_header[5] = new_sizeofcmds
    struct.pack_into("<8I", rewritten, 0, *new_header)
    command_offset = 32
    for command in new_commands:
        rewritten[command_offset : command_offset + len(command)] = command
        command_offset += len(command)
    rewritten[command_offset : 32 + header[5]] = b"\0" * (
        32 + header[5] - command_offset
    )

    old_dyld_info = next(
        command
        for command in commands
        if command["command"] in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY)
    )
    old_stream_fields = struct.unpack_from("<10I", original, old_dyld_info["offset"] + 8)
    old_rebase_off, old_rebase_size = old_stream_fields[0:2]
    old_bind_off, old_bind_size = old_stream_fields[2:4]
    old_weak_off, old_weak_size = old_stream_fields[4:6]
    old_lazy_off, old_lazy_size = old_stream_fields[6:8]

    segment_mapping = {
        text["old_segment_index"]: (0, text["vmaddr"]),
        data_segment["old_segment_index"]: (1, data_vmaddr),
        data_const["old_segment_index"]: (1, data_vmaddr),
        old_linkedit["old_segment_index"]: (2, linkedit_vmaddr),
    }
    transformed_streams = [
        transform_rebase_stream(
            original[old_rebase_off : old_rebase_off + old_rebase_size],
            segments,
            segment_mapping,
        ),
        transform_bind_stream(
            original[old_bind_off : old_bind_off + old_bind_size],
            segments,
            segment_mapping,
        ),
        transform_bind_stream(
            original[old_weak_off : old_weak_off + old_weak_size],
            segments,
            segment_mapping,
        ),
        transform_bind_stream(
            original[old_lazy_off : old_lazy_off + old_lazy_size],
            segments,
            segment_mapping,
        ),
    ]

    stream_offsets = []
    for stream in transformed_streams:
        rewritten.extend(b"\0" * ((-len(rewritten)) % 8))
        stream_offsets.append(len(rewritten))
        rewritten.extend(stream)

    parsed_header, parsed_commands, parsed_segments = parse_macho(rewritten)
    command_by_type = {}
    for command in parsed_commands:
        command_by_type.setdefault(command["command"], []).append(command)

    def rewrite_u32(command: dict, relative_offset: int, value: int) -> None:
        struct.pack_into("<I", rewritten, command["offset"] + relative_offset, value)

    def rewrite_u64(command: dict, relative_offset: int, value: int) -> None:
        struct.pack_into("<Q", rewritten, command["offset"] + relative_offset, value)

    for command in parsed_commands:
        kind = command["command"]
        if kind in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            fields = list(struct.unpack_from("<10I", rewritten, command["offset"] + 8))
            fields[0], fields[1] = stream_offsets[0], len(transformed_streams[0])
            fields[2], fields[3] = stream_offsets[1], len(transformed_streams[1])
            fields[4], fields[5] = stream_offsets[2], len(transformed_streams[2])
            fields[6], fields[7] = stream_offsets[3], len(transformed_streams[3])
            fields[8] = translate_file_offset(fields[8])
            struct.pack_into("<10I", rewritten, command["offset"] + 8, *fields)
        elif kind == LC_SYMTAB:
            fields = list(struct.unpack_from("<4I", rewritten, command["offset"] + 8))
            fields[0] = translate_file_offset(fields[0])
            fields[2] = translate_file_offset(fields[2])
            struct.pack_into("<4I", rewritten, command["offset"] + 8, *fields)
        elif kind == LC_DYSYMTAB:
            fields = list(struct.unpack_from("<18I", rewritten, command["offset"] + 8))
            if fields[15] or fields[17]:
                raise SystemExit("dynamic relocations are not supported")
            for field_index in (6, 8, 10, 12, 14, 16):
                fields[field_index] = translate_file_offset(fields[field_index])
            struct.pack_into("<18I", rewritten, command["offset"] + 8, *fields)
        elif kind in (
            LC_FUNCTION_STARTS,
            LC_DATA_IN_CODE,
            LC_CODE_SIGNATURE,
            LC_SEGMENT_SPLIT_INFO,
            LC_DYLIB_CODE_SIGN_DRS,
            LC_LINKER_OPTIMIZATION_HINT,
            LC_DYLD_EXPORTS_TRIE,
            LC_DYLD_CHAINED_FIXUPS,
        ):
            current = struct.unpack_from("<I", rewritten, command["offset"] + 8)[0]
            rewrite_u32(command, 8, translate_file_offset(current))
        elif kind == LC_MAIN:
            current = struct.unpack_from("<Q", rewritten, command["offset"] + 8)[0]
            rewrite_u64(command, 8, translate_file_offset(current))
        elif kind in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            current = struct.unpack_from("<I", rewritten, command["offset"] + 8)[0]
            rewrite_u32(command, 8, translate_file_offset(current))
        elif kind == LC_NOTE:
            current = struct.unpack_from("<Q", rewritten, command["offset"] + 24)[0]
            rewrite_u64(command, 24, translate_file_offset(current))

    parsed_header, parsed_commands, parsed_segments = parse_macho(rewritten)
    symbol_command = next(
        command for command in parsed_commands if command["command"] == LC_SYMTAB
    )
    symbol_offset, symbol_count = struct.unpack_from(
        "<II", rewritten, symbol_command["offset"] + 8
    )
    for symbol_index in range(symbol_count):
        entry_offset = symbol_offset + symbol_index * 16
        symbol_type = rewritten[entry_offset + 4]
        if symbol_type & N_TYPE == N_SECT:
            old_ordinal = rewritten[entry_offset + 5]
            if old_ordinal not in section_mapping:
                raise SystemExit(f"unknown symbol section ordinal {old_ordinal}")
            rewritten[entry_offset + 5] = section_mapping[old_ordinal]

    parsed_header, parsed_commands, parsed_segments = parse_macho(rewritten)
    parsed_linkedit = next(
        segment for segment in parsed_segments if segment["name"] == "__LINKEDIT"
    )
    final_linkedit_size = len(rewritten) - parsed_linkedit["fileoff"]
    linkedit_command_offset = parsed_linkedit["offset"]
    struct.pack_into("<Q", rewritten, linkedit_command_offset + 48, final_linkedit_size)
    struct.pack_into(
        "<Q",
        rewritten,
        linkedit_command_offset + 32,
        align_up(final_linkedit_size, PAGE_SIZE),
    )

    arguments.mach_o.write_bytes(rewritten)
    print(
        f"merged __DATA_CONST and __DATA into a {data_vmsize:#x}-byte aligned "
        f"segment; output size={len(rewritten)}"
    )


if __name__ == "__main__":
    main()
