"""Validated ELF32 ARM view inside a PDL; no firmware execution or modification."""
from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct


@dataclass(frozen=True)
class Segment:
    offset: int
    virtual: int
    physical: int
    file_size: int
    memory_size: int
    flags: int


class Firmware:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        if not self.data.startswith(b"$PDL_PHONE_INFO_MAGIC$"):
            raise ValueError("Not an expected PDL container")
        self.base = self.data.find(b"\x7fELF")
        if self.base < 0:
            raise ValueError("No ELF found")
        h = struct.unpack_from("<16sHHIIIIIHHHHHH", self.data, self.base)
        if h[0][4:7] != b"\x01\x01\x01" or h[1:4] != (2, 40, 1):
            raise ValueError("Expected executable little-endian ELF32 ARM")
        if h[9] != 32 or not h[10]:
            raise ValueError("Unexpected program header layout")
        self.entry_virtual = h[4]
        self.segments = []
        for i in range(h[10]):
            kind, off, va, pa, fs, ms, flags, alignment = struct.unpack_from(
                "<8I", self.data, self.base + h[5] + i * h[9])
            if kind != 1:
                continue
            if fs > ms or self.base + off + fs > len(self.data):
                raise ValueError(f"Invalid ELF segment {i}")
            if pa + ms > 2**32 or va + ms > 2**32:
                raise ValueError("Segment exceeds ARM32 address space")
            self.segments.append(Segment(self.base + off, va, pa, fs, ms, flags))
        entries = [s for s in self.segments
                   if s.virtual <= self.entry_virtual < s.virtual + s.file_size]
        if len(entries) != 1:
            raise ValueError("Ambiguous or missing entry segment")
        s = entries[0]
        self.entry_physical = s.physical + self.entry_virtual - s.virtual

    def payload(self, segment):
        return self.data[segment.offset:segment.offset + segment.file_size]
