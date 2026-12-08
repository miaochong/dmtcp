#!/usr/bin/env python3
"""Expand an experimental DMTCP delta into an uncompressed native image."""

import argparse
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile


DELTA_V1 = b"DMTCPDL1"
DELTA_V2 = b"DMTCPDL2"
DELTA_V3 = b"DMTCPDL3"
SPAN = struct.Struct("=QQ")
MAX_SPANS = 64
SPAN_TABLE = 0x10
NATIVE_SIGNATURE = b"DMTCP_CHECKPOINT_IMAGE_v4.0\n"
HEADER_SIZE = 4096
AREA_SIZE = 4096
MAX_PATH_SIZE = 4096
CHUNK_SIZE = 1024 * 1024
U32 = struct.Struct("=I")
U64 = struct.Struct("=Q")
AREA_FIELDS = struct.Struct("=9QqQ")
ELF_TYPE_OFFSET = 132
ELF_64 = 1
PROPERTIES_OFFSET = 80
AREA_END = (1 << 64) - 1
MAP_SHARED = 0x01
MAP_PRIVATE = 0x02
MAP_ANONYMOUS = 0x20
ZERO_PAGE = 0x1
ANON_PARENT = 0x2
ANON_CHILD = 0x4
BASE_REFERENCE = 0x8
NATIVE_AREA_KINDS = {0, ZERO_PAGE, ANON_PARENT, ANON_CHILD, ZERO_PAGE | ANON_CHILD}


class ImageError(ValueError):
    """The delta or its base does not match the expected image format."""


def read_exact(source, size, description):
    data = source.read(size)
    if len(data) != size:
        raise ImageError(f"incomplete {description}")
    return data


def copy_exact(source, output, size, description):
    while size:
        data = read_exact(source, min(size, CHUNK_SIZE), description)
        output.write(data)
        size -= len(data)


def read_native_header(source, description):
    header = read_exact(source, HEADER_SIZE, description)
    if not header.startswith(NATIVE_SIGNATURE):
        raise ImageError(f"{description} is not an uncompressed DMTCP v4.0 header")
    if U32.unpack_from(header, ELF_TYPE_OFFSET)[0] != ELF_64:
        raise ImageError(f"{description} does not describe a 64-bit process")
    return header


def read_preamble(delta):
    magic = read_exact(delta, 8, "delta magic")
    if magic not in (DELTA_V1, DELTA_V2, DELTA_V3):
        raise ImageError("this file is not a DMTCP delta")
    path_size = U32.unpack(read_exact(delta, U32.size, "base path length"))[0]
    if not 0 < path_size <= MAX_PATH_SIZE:
        raise ImageError("invalid base path length")
    base_path = os.fsdecode(read_exact(delta, path_size, "base path"))
    if "\0" in base_path or not os.path.isabs(base_path):
        raise ImageError("the recorded base path is not a valid absolute path")
    return magic, base_path, read_native_header(delta, "recorded base header")


def expand_spans(delta, base, base_size, output, remaining):
    while remaining:
        count, = U64.unpack(read_exact(delta, U64.size, "span count"))
        if not 1 <= count <= MAX_SPANS:
            raise ImageError("invalid span count")
        table = read_exact(delta, count * SPAN.size, "span table")
        for length, offset in SPAN.iter_unpack(table):
            if not 0 < length <= remaining or length % AREA_SIZE:
                raise ImageError("invalid span length")
            if offset == AREA_END:
                copy_exact(delta, output, length, "literal pages")
            else:
                if offset < 2 * HEADER_SIZE or offset + length > base_size:
                    raise ImageError("span is outside the base image")
                base.seek(offset)
                copy_exact(base, output, length, "referenced base pages")
            remaining -= length


def expand_areas(delta, base, base_size, output, magic):
    while True:
        area = read_exact(delta, AREA_SIZE, "memory area or end marker")
        addr, end, size, _, _, flags, _, _, _, file_size, properties = (
            AREA_FIELDS.unpack_from(area)
        )
        if size == AREA_END:
            if addr != 0 or delta.read(1):
                raise ImageError("invalid end-of-areas marker")
            output.write(area)
            return

        if size == 0 or end != addr + size:
            raise ImageError(f"invalid memory range at {addr:#x}")

        if properties == ANON_CHILD | SPAN_TABLE and magic in (DELTA_V2, DELTA_V3):
            required = MAP_PRIVATE | MAP_ANONYMOUS
            if flags & (required | MAP_SHARED) != required or addr % AREA_SIZE:
                raise ImageError(f"invalid span table at {addr:#x}")
            header = bytearray(area)
            U64.pack_into(header, PROPERTIES_OFFSET, ANON_CHILD)
            output.write(header)
            expand_spans(delta, base, base_size, output, size)
            continue

        if properties == ANON_CHILD | BASE_REFERENCE and magic == DELTA_V1:
            required_flags = MAP_PRIVATE | MAP_ANONYMOUS
            if (
                flags & (required_flags | MAP_SHARED) != required_flags
                or addr % AREA_SIZE != 0
                or size % AREA_SIZE != 0
            ):
                raise ImageError(f"invalid reference to a memory range at {addr:#x}")
            offset = U64.unpack(read_exact(delta, U64.size, "base offset"))[0]
            if offset < 2 * HEADER_SIZE or offset + size > base_size:
                raise ImageError(f"reference at {addr:#x} is outside the base image")
            native_area = bytearray(area)
            U64.pack_into(native_area, PROPERTIES_OFFSET, ANON_CHILD)
            output.write(native_area)
            base.seek(offset)
            copy_exact(base, output, size, "referenced base pages")
            continue

        if properties not in NATIVE_AREA_KINDS:
            raise ImageError(f"unknown memory area flags {properties:#x} at {addr:#x}")
        output.write(area)
        if properties & (ZERO_PAGE | ANON_PARENT):
            continue
        payload_size = file_size if not flags & MAP_ANONYMOUS and file_size > 0 else size
        if payload_size > size:
            raise ImageError(f"invalid payload size at {addr:#x}")
        copy_exact(delta, output, payload_size, "memory area payload")


def expand(delta_path, output_path, base_override):
    if sys.platform != "linux" or os.uname().machine != "x86_64" or struct.calcsize("P") != 8:
        raise ImageError("this tool supports 64-bit x86 Linux DMTCP images")
    if os.path.lexists(output_path):
        raise FileExistsError(f"output already exists: {output_path}")

    # Walk toward the native root first, then expand in generation order.
    # Keep only the immediate expanded parent while rebuilding its child.
    chain = []
    seen = set()
    current = delta_path
    while True:
        with open(current, "rb") as delta:
            info = os.fstat(delta.fileno())
            identity = (info.st_dev, info.st_ino)
            if identity in seen:
                raise ImageError("cycle in checkpoint ancestry")
            seen.add(identity)
            magic, recorded, _ = read_preamble(delta)
        parent = Path(base_override if not chain and base_override is not None else recorded)
        chain.append(current)
        if magic != DELTA_V3:
            break
        with open(parent, "rb") as source:
            if source.read(8) != DELTA_V3:
                break
        current = parent

    with tempfile.TemporaryDirectory(prefix=".dmtcp-chain-", dir=output_path.parent) as scratch:
        for i, child in enumerate(reversed(chain)):
            last = i + 1 == len(chain)
            destination = output_path if last else Path(scratch) / str(i)
            expand_one(child, destination, parent, last)
            if i:
                parent.unlink()
            parent = destination


def expand_one(delta_path, output_path, parent, final):
    with open(delta_path, "rb") as delta:
        magic, _, expected_header = read_preamble(delta)
        with open(parent, "rb") as base:
            base_stat = os.fstat(base.fileno())
            if not stat.S_ISREG(base_stat.st_mode):
                raise ImageError("the base image must be a regular file")
            if read_native_header(base, "base header") != expected_header:
                raise ImageError("the base image does not match the recorded header")
            if read_native_header(base, "second base header") != expected_header:
                raise ImageError("the base image headers do not match")

            current_header = read_native_header(delta, "current checkpoint header")
            if read_native_header(delta, "second current checkpoint header") != current_header:
                raise ImageError("the current checkpoint headers do not match")

            temporary_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    prefix=".dmtcp-expand-",
                    dir=output_path.parent,
                    delete=False,
                ) as output:
                    temporary_path = output.name
                    output.write(current_header)
                    output.write(current_header)
                    expand_areas(delta, base, base_stat.st_size, output, magic)
                    output.flush()
                    if final:
                        os.fsync(output.fileno())
                os.link(temporary_path, output_path)
            finally:
                if temporary_path is not None:
                    os.unlink(temporary_path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("delta", type=Path, help="experimental DMTCP delta to expand")
    parser.add_argument("output", type=Path, help="path for the new native .dmtcp image")
    parser.add_argument("--base", type=Path, help="override the recorded immediate parent path")
    args = parser.parse_args()
    try:
        expand(args.delta, args.output, args.base)
    except (ImageError, OSError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
