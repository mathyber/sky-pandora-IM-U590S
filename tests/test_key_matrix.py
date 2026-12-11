import unittest

from emulator.devices import SecondaryPICRegisters
from emulator.run import KEY_MATRIX, KEY_ROW_IRQ_BITS


class KeyMatrixTest(unittest.TestCase):
    def pic(self, key, oe, out):
        pic = SecondaryPICRegisters(0, gpio_bank6_input=3)
        pic.__dict__['column_latches'] = {0x400: oe, 0x408: out}
        pic.__dict__['key_down'] = KEY_MATRIX[key] if key is not None else None
        return pic

    def test_no_key_reads_the_seed(self):
        self.assertEqual(self.pic(None, 0xC00, 0).read(0x588, 4), 3)

    def test_idle_scan_with_both_columns_low_sees_any_key(self):
        # Idle: sys_hs drives both columns low, so every key pulls its row.
        self.assertEqual(self.pic(0x1E, 0xC00, 0).read(0x588, 4), 2)
        self.assertEqual(self.pic(0x1D, 0xC00, 0).read(0x588, 4), 1)

    def test_column_scan_only_sees_keys_on_the_driven_column(self):
        # Scanning column 0x400: only it is an output driving 0.
        self.assertEqual(self.pic(0x1E, 0x400, 0).read(0x588, 4), 2)
        self.assertEqual(self.pic(0x1C, 0x400, 0).read(0x588, 4), 3)
        self.assertEqual(self.pic(0x1C, 0x800, 0).read(0x588, 4), 2)

    def test_column_driving_high_does_not_pull_the_row(self):
        self.assertEqual(self.pic(0x1E, 0xC00, 0x400).read(0x588, 4), 3)

    def test_rows_map_to_group_3_bits_of_gpio_62_and_63(self):
        self.assertEqual(KEY_ROW_IRQ_BITS, {0x1: 0x80, 0x2: 0x100})


if __name__ == '__main__':
    unittest.main()
