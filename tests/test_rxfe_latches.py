import unittest

from emulator.devices import AuxiliaryClockInit, ClockCGCRegisters, RXFELatches, UnsupportedRegister


class RXFELatchTests(unittest.TestCase):
    def test_latches_read_back_and_unwritten_value(self):
        rxfe = RXFELatches(0)
        bank = ClockCGCRegisters(0x90000000, 0)
        bank.windows = (rxfe,)
        self.assertEqual(bank.read(0x404, 4), 0)
        bank.write(0x404, 4, 0xC13)
        self.assertEqual(bank.read(0x404, 4), 0xC13)
        self.assertEqual(rxfe.state()['unwritten_reads'], {'0x90000404': 1})
        aux = AuxiliaryClockInit()
        aux.windows = (rxfe,)
        aux.write(0x608, 4, 0x55)
        self.assertEqual(rxfe.values[0x90005608], 0x55)

    def test_outside_windows_stays_strict(self):
        bank = ClockCGCRegisters(0x90000000, 0)
        rxfe = RXFELatches(0)
        bank.windows = (rxfe,)
        self.assertFalse(rxfe.owns(0x90000494))
        with self.assertRaises(UnsupportedRegister):
            bank.write(0x500, 4, 1)
        with self.assertRaises(UnsupportedRegister):
            rxfe.read(0x90000404, 2)

    def test_sbi_hw_request_enable_is_write_only(self):
        from emulator.devices import SBIHwRequestEnable, UIMInitializationRegisters
        hwreq = SBIHwRequestEnable()
        aux, uim = AuxiliaryClockInit(), UIMInitializationRegisters()
        aux.windows = uim.windows = (hwreq,)
        aux.write(0x54C, 4, 0x2000)
        uim.write(0x644, 4, 0x2000)
        self.assertEqual(hwreq.writes, 2)
        with self.assertRaises(UnsupportedRegister):
            aux.read(0x54C, 4)
        self.assertFalse(hwreq.owns(0x9000558C))


    def test_wcdma_dl_latches_on_clock_gate(self):
        from emulator.devices import ClockGateInit, WCDMA_DL_WINDOWS
        dl = RXFELatches(0, WCDMA_DL_WINDOWS, ())
        gate = ClockGateInit()
        gate.windows = (dl,)
        self.assertEqual(gate.read(0x894, 4), 0)
        gate.write(0xD08, 4, 1)
        self.assertEqual(gate.read(0xD08, 4), 1)
        self.assertFalse(dl.owns(0x9000103C))
        with self.assertRaises(UnsupportedRegister):
            gate.read(0xE00, 4)


    def test_read_only_tx_status_word(self):
        from emulator.devices import ReadOnlyWord
        word = ReadOnlyWord(0x90001470, 0)
        self.assertTrue(word.owns(0x90001470))
        self.assertFalse(word.owns(0x9000146C))
        self.assertEqual(word.read(0x90001470, 4), 0)
        with self.assertRaises(UnsupportedRegister):
            word.write(0x90001470, 4, 1)
        with self.assertRaises(UnsupportedRegister):
            word.read(0x90001470, 2)


if __name__ == '__main__':
    unittest.main()
