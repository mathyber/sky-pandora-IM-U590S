"""Snapshot frame rendering through a guest page table, without firmware."""
import struct
import tempfile
import unittest
from pathlib import Path

from emulator import snapshot as snapshots
from emulator.snapshot_frame import SnapshotMemory, rgb565_rgba, scale


class SnapshotFrameTests(unittest.TestCase):
    def test_reads_virtual_frame_across_small_pages(self):
        memory = bytearray(0x10000)
        table = 0x4000
        struct.pack_into('<I', memory, table + (0x066 << 2), 0x8000 | 1)          # coarse table
        struct.pack_into('<I', memory, 0x8000 + 0x38*4, 0xA000 | 2)               # 0x06638000
        struct.pack_into('<I', memory, 0x8000 + 0x39*4, 0xC000 | 2)               # 0x06639000
        memory[0xAFFE:0xB000] = struct.pack('<H', 0xF800)                         # red
        memory[0xC000:0xC002] = struct.pack('<H', 0x001F)                         # blue
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'frame.snap'
            snapshots.save(path, fingerprint={}, instructions=0, context=None,
                           memory=[(0, len(memory), bytes(memory))], cells_blob=b'')
            view = SnapshotMemory(path, table)
            raw = view.read(0x06638FFE, 4)
            with self.assertRaises(ValueError):
                view.read(0x06700000, 2)
        rgba = rgb565_rgba(raw)
        self.assertEqual(rgba, bytes((255, 0, 0, 255, 0, 0, 255, 255)))
        self.assertEqual(scale(rgba, 2, 1, 2), rgba[:4]*2 + rgba[4:]*2 + rgba[:4]*2 + rgba[4:]*2)


if __name__ == '__main__':
    unittest.main()
