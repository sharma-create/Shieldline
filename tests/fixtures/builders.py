"""Builds small, harmless, synthetic files for tests. Nothing here is malware:
the 'PE' is a header-only stub that cannot execute meaningfully."""
import io
import struct
import zipfile


def _align(n: int, a: int = 0x200) -> int:
    return (n + a - 1) // a * a


def make_pe(dll: bool = False, e_lfanew: int = 0x80, machine: int = 0x14C, sections: int = 1, *,
            pe32plus: bool = False, size_of_optional: int | None = None, opt_magic: int | None = None,
            ndd: int = 16, section_raw_oob: bool = False, nsec_field: int | None = None) -> bytes:
    """Structurally COMPLETE synthetic PE (DOS hdr, COFF, optional hdr, data dirs,
    section table, section data). Keyword args deliberately corrupt one field.
    Harmless: it contains no code and is not meant to run."""
    opt_size = (112 if pe32plus else 96) + 8 * 16
    # Physical layout position; the e_lfanew FIELD may lie (e.g. 0x7FFFFFFF) without allocating that much.
    pos = e_lfanew if 0x40 <= e_lfanew <= 0x1000 else 0x40
    hdr_end = pos + 24 + opt_size + 40 * sections
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, opt_magic if opt_magic is not None else (0x20B if pe32plus else 0x10B))
    struct.pack_into("<I", opt, 60, _align(hdr_end))                      # SizeOfHeaders
    struct.pack_into("<I", opt, 108 if pe32plus else 92, ndd)             # NumberOfRvaAndSizes
    dos = bytearray(pos)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)
    chars = 0x2102 if dll else 0x0102
    declared_opt = opt_size if size_of_optional is None else size_of_optional
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", machine, sections if nsec_field is None else nsec_field,
                       0, 0, 0, declared_opt, chars)
    table = bytearray()
    data_start = _align(hdr_end)
    for i in range(sections):
        raw_ptr = 0x7FFFF000 if section_raw_oob else data_start + i * 0x200
        table += struct.pack("<8sIIIIIIHHI", b".text\0\0\0", 0x1000, 0x1000 * (i + 1), 0x200, raw_ptr, 0, 0, 0, 0, 0x60000020)
    blob = bytes(dos) + coff + bytes(opt) + bytes(table)
    if sections:
        blob += b"\x00" * (data_start - len(blob)) + b"\x00" * (0x200 * sections)
    return blob


def make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    return buf.getvalue()


def make_docx() -> bytes:
    return make_zip({"[Content_Types].xml": b"<x/>", "word/document.xml": b"<w/>"})


def make_jar() -> bytes:
    return make_zip({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n", "A.class": b"\xca\xfe"})


OLE = bytes.fromhex("d0cf11e0a1b11ae1") + b"\x00" * 504
LNK = b"L\x00\x00\x00" + bytes.fromhex("0114020000000000c000000000000046") + b"\x00" * 60
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 32
PDF = b"%PDF-1.7\n%%EOF\n"
PS1 = b"param($x)\n$y = 1\nWrite-Host $y\n"
BAT = b"@echo off\nset A=1\ngoto end\n:end\n"
VBS = b'Dim a\nSet o = CreateObject("WScript.Shell")\n'
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
