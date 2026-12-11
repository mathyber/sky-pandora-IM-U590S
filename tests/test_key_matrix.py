import unittest

from emulator.devices import PMICRegisters, SecondaryPICRegisters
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


class PowerKeyTest(unittest.TestCase):
    def pmic(self):
        pmic = PMICRegisters({0x02: 0x30}, 0)
        pmic.write(0, 0x33, 0x08)  # a guest clear stored by the plain model: must not read back
        pmic.enable_power_key()
        return pmic

    def test_idle_reads_no_pending_and_released(self):
        pmic = self.pmic()
        self.assertEqual((pmic.read(0, 0x30), pmic.read(0, 0x33), pmic.read(0, 0x41)), (0, 0, 0))
        self.assertFalse(pmic.irq_asserted())

    def test_press_latches_status_master_and_real_time_bit(self):
        pmic = self.pmic()
        pmic.power_key(True)
        self.assertEqual((pmic.read(0, 0x30), pmic.read(0, 0x33), pmic.read(0, 0x41)), (0x08, 0x08, 0x08))
        self.assertTrue(pmic.irq_asserted())
        pmic.write(0, 0x33, 0x08)  # pm_clear_irq(0x0C): write 1 to clear
        self.assertEqual((pmic.read(0, 0x30), pmic.read(0, 0x33), pmic.read(0, 0x41)), (0, 0, 0x08))
        pmic.power_key(False)
        self.assertEqual((pmic.read(0, 0x33), pmic.read(0, 0x41)), (0x04, 0))

    def test_mask_register_holds_the_line_low(self):
        pmic = self.pmic()
        pmic.write(0, 0x3A, 0x08)  # pm_disable_irq(0x0C)
        pmic.power_key(True)
        self.assertFalse(pmic.irq_asserted())
        self.assertEqual(pmic.read(0, 0x30), 0)


if __name__ == '__main__':
    unittest.main()
