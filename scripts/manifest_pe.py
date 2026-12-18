#!/usr/bin/env python3
"""Build one AMD64 COFF RT_MANIFEST object and check the linked PE resource."""

import argparse
from pathlib import Path
from struct import error as StructError, pack, unpack_from
from xml.etree import ElementTree as ET


LEVELS = {"user": "asInvoker", "admin": "requireAdministrator"}
AMD64 = 0x8664
DIRECTORY = 1 << 31
MANIFEST_DIR = Path(__file__).resolve().parents[1] / "deploy" / "windows"


def manifest(variant):
    data = (MANIFEST_DIR / f"remotecat-{variant}.manifest").read_bytes()
    root = ET.fromstring(data)
    ns = {"v3": "urn:schemas-microsoft-com:asm.v3"}
    levels = root.findall("v3:trustInfo/v3:security/v3:requestedPrivileges/v3:requestedExecutionLevel", ns)
    if len(levels) != 1 or levels[0].attrib != {"level": LEVELS[variant], "uiAccess": "false"}:
        raise ValueError(f"invalid {variant} UAC policy")
    return data


def coff(xml):
    # Three 24-byte single-ID directories: RT_MANIFEST / process #1 / neutral.
    def directory(key, child):
        return pack("<IIHHHHII", 0, 0, 0, 0, 0, 1, key, child)

    section = (directory(24, DIRECTORY | 24) + directory(1, DIRECTORY | 48)
               + directory(0, 72) + pack("<IIII", 88, len(xml), 0, 0) + xml)
    section += bytes(-len(section) % 4)
    raw = 20 + 40  # file header + one section header
    reloc = raw + len(section)
    header = pack("<HHIIIHH", AMD64, 1, 0, reloc + 10, 2, 0, 0)
    sh = pack("<8sIIIIIIHHI", b".rsrc", 0, 0, len(section), raw, reloc, 0, 1, 0, 0x40300040)
    # IMAGE_REL_AMD64_ADDR32NB: add the linked section RVA to OffsetToData.
    fixup = pack("<IIH", 72, 0, 3)
    symbol = pack("<8sIhHBB", b".rsrc", 0, 1, 0, 3, 1)
    aux = pack("<IHHIhB3x", len(section), 1, 0, 0, 0, 0)
    return header + sh + section + fixup + symbol + aux + pack("<I", 4)


def extract_manifest(pe):
    """Walk the PE32+ resource data directory, not an XML string search."""
    def u32(offset):
        return unpack_from("<I", pe, offset)[0]

    nt = u32(0x3C)
    if pe[:2] != b"MZ" or pe[nt:nt + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    machine, count, opt_size = unpack_from("<HH12xH", pe, nt + 4)
    opt = nt + 24
    if machine != AMD64 or opt_size < 136 or unpack_from("<H", pe, opt)[0] != 0x20B:
        raise ValueError("expected AMD64 PE32+")
    if u32(opt + 108) < 3:
        raise ValueError("missing resource directory")
    rva, size = unpack_from("<II", pe, opt + 112 + 2 * 8)
    for i in range(count):
        start = opt + opt_size + i * 40
        virtual_size, va, raw_size, raw = unpack_from("<IIII", pe, start + 8)
        if va <= rva and rva + size <= va + min(virtual_size, raw_size):
            base = raw + rva - va
            break
    else:
        raise ValueError("resource directory outside PE sections")
    rs = memoryview(pe)[base:base + size]
    offset = 0
    for key, flag in ((24, DIRECTORY), (1, DIRECTORY), (0, 0)):
        names, ids, entry, child = unpack_from("<HHII", rs, offset + 12)
        if (names, ids, entry, child & DIRECTORY) != (0, 1, key, flag):
            raise ValueError("expected only RT_MANIFEST / #1 / neutral")
        offset = child & ~DIRECTORY
    address, length = unpack_from("<II", rs, offset)
    if address < rva or address + length > rva + len(rs):
        raise ValueError("invalid manifest RVA or size")
    return bytes(rs[address - rva:address - rva + length])


def verify(variant, path):
    if extract_manifest(path.read_bytes()) != manifest(variant):
        raise ValueError(f"{path}: embedded manifest differs from {variant} source")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("generate", "verify"))
    parser.add_argument("variant", choices=LEVELS)
    parser.add_argument("path", type=Path, help="output .syso or input .exe")
    parser.add_argument("--overlay", type=Path, help="virtual .syso path for go build; emit overlay JSON")
    args = parser.parse_args()
    if args.action == "generate":
        args.path.write_bytes(coff(manifest(args.variant)))
        if args.overlay:
            print(json.dumps({"Replace": {str(args.overlay.resolve()): str(args.path.resolve())}}))
    else:
        verify(args.variant, args.path)
        print(f"{args.path.name}: RT_MANIFEST #1 verified ({LEVELS[args.variant]}, uiAccess=false)")


if __name__ == "__main__":
    try:
        main()
    except (OSError, StructError, ET.ParseError, ValueError) as exc:
        raise SystemExit(f"manifest: {exc}") from exc
