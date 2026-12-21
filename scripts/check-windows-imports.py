#!/usr/bin/env python3
"""Reject PE images that require a separately installed Visual C++ runtime."""

import argparse
from pathlib import Path, PureWindowsPath
import re
import struct
import sys


VC_RUNTIME = re.compile(r"vcruntime|msvcp|msvcr[0-9]+|concrt|vcomp|vccorlib|ucrtbased", re.IGNORECASE)


def read_imports(data):
    def unpack(fmt, offset):
        return struct.unpack_from("<" + fmt, data, offset)

    if data[:2] != b"MZ" or len(data) < 64:
        raise ValueError("missing PE DOS header")
    pe, = unpack("I", 0x3c)
    if pe < 64 or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    _, section_count, _, _, _, optional_size, _ = unpack("HHIIIHH", pe + 4)
    optional = pe + 24
    section_table = optional + optional_size
    magic, = unpack("H", optional)
    if magic == 0x10b:  # PE32
        directories, base_format, base_offset = 96, "I", 28
    elif magic == 0x20b:  # PE32+
        directories, base_format, base_offset = 112, "Q", 24
    else:
        raise ValueError("unknown PE optional header format")
    if optional_size < directories or section_table + 40 * section_count > len(data):
        raise ValueError("truncated PE headers")
    image_base, = unpack(base_format, optional + base_offset)
    headers_size, = unpack("I", optional + 60)
    count, = unpack("I", optional + directories - 4)
    if count > (optional_size - directories) // 8:
        raise ValueError("truncated PE data directories")
    if not section_table + 40 * section_count <= headers_size <= len(data):
        raise ValueError("invalid PE headers size")

    sections = []
    for offset in range(section_table, section_table + 40 * section_count, 40):
        virtual_size, address, raw_size, start = unpack("IIII", offset + 8)
        extent = max(virtual_size, raw_size)
        if extent:
            sections.append((address, address + extent, start, raw_size))
    sections.sort()
    previous_end = headers_size
    for address, end, _, _ in sections:
        if address < previous_end or end > 1 << 32:
            raise ValueError("invalid PE section ranges")
        previous_end = end

    def file_span(rva):
        """Return the file offset of the RVA and the end of its backed range."""
        if 0 < rva < headers_size:
            return rva, headers_size
        for address, end, start, raw_size in sections:
            if address <= rva < end:
                delta = rva - address
                if delta < raw_size and headers_size <= start <= len(data) - raw_size:
                    return start + delta, start + raw_size
                break
        raise ValueError(f"import RVA {rva:#x} is not backed by file data")

    imports = {"regular": [], "delay-load": []}
    for index, kind, words, name_field in ((1, "regular", 5, 3), (13, "delay-load", 8, 1)):
        if index >= count:
            continue
        rva, size = unpack("II", optional + directories + 8 * index)
        if rva == size == 0:
            continue
        start, end = file_span(rva)
        if size > end - start:
            raise ValueError(f"truncated {kind} import directory")
        stride = 4 * words
        for offset in range(start, start + size - stride + 1, stride):
            fields = unpack(f"{words}I", offset)
            if not any(fields):
                break
            name_rva = fields[name_field]
            if index == 13:
                if fields[0] == 0:
                    # Older delay descriptors store virtual addresses, not RVAs.
                    name_rva -= image_base
                elif fields[0] != 1:
                    raise ValueError("unknown delay-load import attributes")
            name_start, name_end = file_span(name_rva)
            nul = data.find(b"\0", name_start, name_end)
            if nul <= name_start:
                raise ValueError(f"missing or unterminated {kind} import name")
            name = data[name_start:nul].decode("ascii")
            if not name.isprintable():
                raise ValueError(f"invalid {kind} import name")
            imports[kind].append(name)
        else:
            raise ValueError(f"missing {kind} import directory terminator")
    return imports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    try:
        imports = read_imports(args.binary.read_bytes())
    except (OSError, ValueError, struct.error) as error:
        print(f"{args.binary}: cannot read PE imports: {error}", file=sys.stderr)
        return 1
    forbidden = sorted({name for names in imports.values() for name in names
                        if VC_RUNTIME.match(PureWindowsPath(name).name)}, key=str.lower)
    if forbidden:
        print(f"{args.binary}: forbidden VC runtime imports: {', '.join(forbidden)}", file=sys.stderr)
        return 1
    print(f"{args.binary}: no VC runtime imports")
    for kind, names in imports.items():
        print(f"  {kind}: {', '.join(names) or '(none)'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
