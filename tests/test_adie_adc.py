import unittest

from emulator.devices import AdieRegisters, PMICRegisters, UnsupportedRegister


class AdieAdcTests(unittest.TestCase):
    def setUp(self):
        self.pmic = PMICRegisters({0x1D: 0x19})  # AMUX channel 1, prescale 9
        self.adie = AdieRegisters()
        self.adie.write(0, 0x4F, 0xC1)  # 8-bit mode (bits 2-3 clear)

    def test_code_for_selected_channel(self):
        self.adie.set_adc({1: 0x9B}, self.pmic)
        self.assertEqual(self.adie.read(0, 0x54), 0x01)
        self.assertEqual(self.adie.read(0, 0x53), 0x9B)
        self.assertEqual(self.adie.read(0, 0x4F), 0xC1)
        self.assertEqual(self.adie.state()['adc_conversions'], [dict(channel=1, prescale=9, code=0x9B)])

    def test_unknown_channel_and_mode_stop(self):
        self.adie.set_adc({2: 0x10}, self.pmic)
        with self.assertRaises(UnsupportedRegister):
            self.adie.read(0, 0x53)
        self.adie.set_adc({1: 0x10}, self.pmic)
        self.adie.write(0, 0x4F, 0xC9)  # 12-bit mode
        with self.assertRaises(UnsupportedRegister):
            self.adie.read(0, 0x53)

    def test_default_still_unknown(self):
        with self.assertRaises(UnsupportedRegister):
            AdieRegisters().read(0, 0x53)
        with self.assertRaises(ValueError):
            AdieRegisters().set_adc({1: 0x9B}, None)


    def test_adie_register_seed_is_explicit(self):
        from emulator.devices import AdieRegisters, UnsupportedRegister
        adie = AdieRegisters()
        with self.assertRaises(UnsupportedRegister):
            adie.read(0, 0)
        adie.seed({0: 0})
        self.assertEqual(adie.read(0, 0), 0)
        with self.assertRaises(ValueError):
            adie.seed({0x100: 0})


if __name__ == '__main__':
    unittest.main()
