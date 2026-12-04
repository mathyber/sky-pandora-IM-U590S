"""Read-only inspection of the supplied PDL and its embedded ARM ELF.

Usage: python tools/pdl_inspect.py [firmware.pdl]
Offsets printed here are offsets in the PDL, unless explicitly ELF-relative.
Does not execute firmware or assume the entire PDL is a flash dump.
"""
from pathlib import Path
import hashlib
import struct
import sys


def inspect(path):
    data = path.read_bytes()
    print(f"File: {path}\nBytes: {len(data)}")
    print(f"SHA256: {hashlib.sha256(data).hexdigest()}")
    if not data.startswith(b"$PDL_PHONE_INFO_MAGIC$"):
        raise ValueError("Not the expected PDL container")
    for label, offset, size in [("Model", 0x24, 16), ("Version", 0x34, 16),
                                ("Date", 0x4c, 16), ("Time", 0x5c, 16)]:
        print(f"{label}: {data[offset:offset+size].split(bytes([0]))[0].decode('ascii')}")
    base = data.find(b"\x7fELF")
    if base < 0:
        raise ValueError("ELF not found")
    h = struct.unpack_from("<16sHHIIIIIHHHHHH", data, base)
    if h[0][4:6] != b"\x01\x01" or h[2] != 40:
        raise ValueError("Expected little-endian ELF32 ARM")
    print(f"ELF at {base:#x}; entry (virtual): {h[4]:#x}; program headers: {h[10]}")
    print("idx  PDL offset  virtual     physical    file bytes  memory bytes flags")
    for i in range(h[10]):
        kind, off, va, pa, fs, ms, flags, align = struct.unpack_from(
            "<8I", data, base + h[5] + i * h[9])
        if base + off + fs > len(data):
            raise ValueError(f"Segment {i} exceeds container")
        print(f"{i:2}   {base+off:08x}    {va:08x}    {pa:08x}    {fs:08x}    {ms:08x}     {flags:08x}")
    print("Evidence strings (first occurrence):")
    for term in [b"OKL4 -", b"M6290A-", b"rex.c", b"WIPI\\HAL", b"pal_lcd.c",
                 b"AMSS.MODEM_CODE_1", b"ARM9_QUALCOMM"]:
        off = data.find(term)
        if off >= 0:
            value = data[off:off+160].split(bytes([0]))[0]
            print(f"{off:#010x}: {value!r}")


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else next(
        Path("sky-pandora-sources").rglob("*.pdl"))
    inspect(path)
