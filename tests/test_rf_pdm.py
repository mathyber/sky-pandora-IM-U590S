import unittest

from emulator.devices import AuxiliaryClockInit, ClockCGCRegisters, UnsupportedRegister


class RFPdmTests(unittest.TestCase):
    def test_pdm_block_seed_and_clear_only_control(self):
        bank = ClockCGCRegisters(0x90001000, 0, pdm_control_word=0x47F)
        for offset, value in ((0x428, 0x15E), (0x42C, 0), (0x434, 0), (0x428, 0x20)):
            bank.write(offset, 4, value)
        self.assertEqual(bank.read(0x400, 4), 0x47F)
        bank.write(0x400, 4, 0x47F & 0x46D)
        self.assertEqual(bank.read(0x400, 4), 0x46D)
        with self.assertRaises(UnsupportedRegister):
            bank.write(0x400, 4, 0x46D | 0x2)  # setting a bit is not an observed operation
        self.assertEqual(len(bank.state()['pdm_history']), 5)

    def test_disabled_by_default(self):
        bank = ClockCGCRegisters(0x90001000, 0)
        with self.assertRaises(UnsupportedRegister):
            bank.write(0x428, 4, 0x15E)
        with self.assertRaises(UnsupportedRegister):
            bank.read(0x400, 4)
        with self.assertRaises(UnsupportedRegister):
            AuxiliaryClockInit().write(0x868, 4, 0)
        aux = AuxiliaryClockInit(pdm_writes=True)
        aux.write(0x868, 4, 0)
        aux.write(0x86C, 4, 0)
        self.assertEqual(aux.state()['pdm_pair_writes'], {0x868: 0, 0x86C: 0})


    def test_lna_constant_stores_and_discarded_reads(self):
        strict = ClockCGCRegisters(0x90001000, 0)
        with self.assertRaises(UnsupportedRegister):
            strict.write(0x404, 4, 0x3060)
        bank = ClockCGCRegisters(0x90001000, 0, lna_writes=True)
        bank.write(0x404, 4, 0x3060)
        self.assertEqual(bank.read_lna_discarded(0x474, 4, 0x0220E8B2), 0)
        bank.write(0x474, 4, 0x1001)
        with self.assertRaises(UnsupportedRegister):
            bank.write(0x404, 4, 0x3061)
        with self.assertRaises(UnsupportedRegister):
            bank.read_lna_discarded(0x410, 4, 0x0220E8B2)
        with self.assertRaises(ValueError):
            ClockCGCRegisters(0x90006000, 0, lna_writes=True)


    def test_pdm_control_rx_agc_enable_shape_only(self):
        bank = ClockCGCRegisters(0x90001000, 0, pdm_control_word=0x47F)
        bank.write(0x400, 4, (0x47F & 0x6D) | 0x300)
        self.assertEqual(bank.read(0x400, 4), 0x36D)
        with self.assertRaises(UnsupportedRegister):
            bank.write(0x400, 4, 0x400)


    def test_lna_pa_range_override_shape(self):
        bank = ClockCGCRegisters(0x90001000, 0, lna_writes=True)
        with self.assertRaises(UnsupportedRegister):
            bank.write(0x404, 4, 0x50A0E)  # no latched value yet
        bank.write(0x404, 4, 0x50A12)
        bank.write(0x404, 4, 0x50A0E)
        self.assertEqual(bank.read(0x404, 4), 0x50A0E)
        bank.write(0x404, 4, 0x50A02)
        with self.assertRaises(UnsupportedRegister):
            bank.write(0x404, 4, 0x50A1E)


if __name__ == '__main__':
    unittest.main()
