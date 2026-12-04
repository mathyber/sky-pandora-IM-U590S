"""Pool filtering and malformed-record checks independent of proprietary images."""
import struct
from types import SimpleNamespace
import unittest
from emulator.bootinfo import BootInfo


def record(opcode, *words):
    return struct.pack('<'+'I'*(len(words)+1), (opcode << 16) | (4+4*len(words)), *words)


def image(body):
    data = record(1, 0x1960021D, 7, 0) + body
    segment = SimpleNamespace(offset=0, file_size=len(data))
    return SimpleNamespace(data=data, segments=[segment], payload=lambda s: data)


class BootInfoTests(unittest.TestCase):
    def test_physical_ram_does_not_include_virtual_or_io_pools(self):
        info = BootInfo(image(record(17, 0x10030000, 0xAFFFFFFF, 0xA860000, 0xFFFFFFF)
                              + record(5, 3, 0xF0000000, 0xFFFFFFFF)
                              + record(6, 2, 0x32E8000, 0x32E8FFF)
                              + record(6, 15, 0x20000000, 0xB00FFFFF)
                              + record(9, 0x10000000, 0x1000, 0x123000, 1, 0x12)
                              + record(2)))
        regions = info.ram_regions()
        self.assertIn((0x32E8000, 0x1000), regions)
        self.assertIn((0x123000, 0x1000), regions)
        self.assertFalse(any(start <= 0x80000520 < start+size for start, size in regions))
        self.assertFalse(any(start >= 0xF0000000 for start, size in regions))
        self.assertEqual(info.excluded_physical_pools[0]['pool'], 15)

    def test_truncated_record_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Invalid bootinfo record'):
            BootInfo(image(struct.pack('<I', 0x00110014)+b'\0'*4))

    def test_missing_end_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Missing bootinfo END'):
            BootInfo(image(record(17, 0x10030000, 0xAFFFFFFF, 0xA860000, 0xFFFFFFF)))
