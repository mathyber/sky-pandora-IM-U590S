"""Bounded parser for the version-7 Iguana bootinfo stream in this image.

Record framing checked against the public OKL4 2.1.1 bootinfo definitions.
INIT_MEM creates default virtual (1), physical (2), and direct virtual (3) pools.
Only INIT_MEM, physical pool 2, and scrubbed MAP backing become RAM.
Other physical pools may contain devices and are deliberately excluded.
"""
from dataclasses import dataclass
import struct


@dataclass(frozen=True)
class Record:
    offset: int
    opcode: int
    size: int
    words: tuple


class BootInfo:
    def __init__(self, firmware):
        marker = struct.pack('<4I', 0x00010010, 0x1960021D, 7, 0)
        candidates = []
        for segment in firmware.segments:
            payload = firmware.payload(segment)
            at = payload.find(marker)
            if at >= 0:
                candidates.append((segment.offset+at, segment.offset+segment.file_size))
        if len(candidates) != 1:
            raise ValueError('Expected a unique v7 bootinfo header in file-backed ELF segments')
        self.offset, end = candidates[0]
        position = self.offset
        self.records = []
        while position + 4 <= end:
            header = struct.unpack_from('<I', firmware.data, position)[0]
            opcode, size = header >> 16, header & 0xFFFF
            if size < 4 or size % 4 or position+size > end:
                raise ValueError(f'Invalid bootinfo record at {position:#x}')
            words = struct.unpack_from('<'+'I'*((size-4)//4), firmware.data, position+4)
            self.records.append(Record(position, opcode, size, words))
            position += size
            if opcode == 2:
                if size != 4:
                    raise ValueError('Invalid bootinfo END record')
                break
        else:
            raise ValueError('Missing bootinfo END within ELF segment')
        self.end = position
        self.ram_evidence = []
        self.components = []
        self.excluded_physical_pools = []
        for record in self.records:
            if record.opcode == 17:
                if record.size != 20:
                    raise ValueError('Unexpected INIT_MEM record size')
                va_start, va_end, start, last = record.words
                self._add_ram(record, start, last, 'INIT_MEM physical interval')
            elif record.opcode == 6:
                if record.size != 16:
                    raise ValueError('Unexpected ADD_PHYS_MEM record size')
                pool, start, last = record.words
                if pool == 2:
                    self._add_ram(record, start, last, 'ADD_PHYS_MEM default physical pool 2')
                else:
                    self.excluded_physical_pools.append(dict(pool=pool, start=start, end_inclusive=last,
                                                            record_offset=record.offset))
            elif record.opcode == 9:
                if record.size != 24:
                    raise ValueError('Unexpected MAP record size')
                virtual, size, physical, scrub, mode = record.words
                if scrub == 1:
                    self._add_ram(record, physical, physical+size-1, 'MAP physical backing with scrub=1')
            elif record.opcode == 7:
                if record.size < 24:
                    raise ValueError('Short component/thread record')
                payload = firmware.data[record.offset+20:record.offset+record.size]
                name = payload.split(b'\0')[0].decode('ascii', errors='backslashreplace')
                self.components.append(dict(record_offset=record.offset,
                                            owner=record.words[0], entry=record.words[1], name=name))
        if sum(item['size'] for item in self.ram_evidence) > 512*1024*1024:
            raise ValueError('Implausibly large RAM pool; review bootinfo interpretation')

    def _add_ram(self, record, start, last, basis):
        if start > last or last >= 2**32 or start % 4096 or (last+1) % 4096:
            raise ValueError('Bootinfo RAM must have page-aligned inclusive bounds')
        self.ram_evidence.append(dict(start=start, size=last+1-start,
                                      record_offset=record.offset, basis=basis))

    def ram_regions(self):
        return [(item['start'], item['size']) for item in self.ram_evidence]

    def summary(self):
        return dict(offset=self.offset, end=self.end, record_count=len(self.records),
                    version=7, ram=self.ram_evidence, components=self.components,
                    excluded_physical_pools=self.excluded_physical_pools,
                    interpretation='Record layout checked against public OKL4; pool roles and RAM use cross-checked with image; not measured physical hardware')
