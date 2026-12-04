"""Integration regressions against the user's local, unmodified PDL.

No copyrighted firmware is bundled. Tests skip when the matching image is absent.
"""
from pathlib import Path
import unittest
from emulator.firmware import Firmware
from emulator.run import probe


class BootProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            raise unittest.SkipTest('Local S0189128 PDL is required')
        cls.firmware = Firmware(paths[0])
        if cls.firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            raise unittest.SkipTest('Different firmware revision')

    def test_guest_enables_mmu_before_missing_ram(self):
        result = probe(self.firmware, 100000, 30)
        self.assertEqual(result['stop'], 'unmapped_memory')
        self.assertEqual(result['unmapped']['address'], 0x130000)
        self.assertEqual(result['registers']['pc'], 0xF0004868)
        self.assertEqual(result['cp15']['translation_table'], 0x124000)
        self.assertTrue(result['cp15']['control'] & 1)
        self.assertTrue(result['payload_verified'])
        self.assertTrue(any(i['pc'] >= 0xF0000000 and i['physical'] < 0x200000
                            for i in result['trace_tail']))

    def test_explicit_ram_reaches_first_hardware_write(self):
        result = probe(self.firmware, 100000, 30, [(0x100000, 0x100000)])
        self.assertEqual(result['stop'], 'unmapped_memory')
        self.assertEqual(result['unmapped']['address'], 0x80000520)
        self.assertEqual(result['unmapped']['size'], 4)
        self.assertEqual(result['registers']['pc'], 0xF0012F88)
        self.assertTrue(result['cp15']['control'] & 1)


if __name__ == '__main__':
    unittest.main()
