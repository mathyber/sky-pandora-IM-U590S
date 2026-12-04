"""Trailer validation without requiring proprietary firmware."""
import struct
import unittest
from emulator.bootstrap import section_directory


class SectionDirectoryTests(unittest.TestCase):
    def test_invalid_footer_pointer_is_rejected(self):
        with self.assertRaises(ValueError):
            section_directory(bytes(28)+struct.pack('<I', 0xFFFFFFF0))

    def test_section_must_fit_before_directory(self):
        header = struct.pack('<4I', 1, 0, 0, 0)
        row = struct.pack('<12I', 0x10003, 0x160, 0, 0, 0x100, 0, 0, 0, 0, 0, 0, 0)
        row += b'CONFIG\0'+bytes(41)
        data = bytes(16)+header+row+struct.pack('<4I', 0, 0, 0, 16)
        with self.assertRaisesRegex(ValueError, 'section range'):
            section_directory(data)
