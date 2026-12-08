import unittest

from emulator.devices import AuxiliaryClockInit, ClockCGCRegisters, RXFELatches, UnsupportedRegister


class RXFELatchTests(unittest.TestCase):
    def test_latches_read_back_and_unwritten_value(self):
        rxfe = RXFELatches(0)
        bank = ClockCGCRegisters(0x90000000, 0)
        bank.rxfe = rxfe
        self.assertEqual(bank.read(0x404, 4), 0)
        bank.write(0x404, 4, 0xC13)
        self.assertEqual(bank.read(0x404, 4), 0xC13)
        self.assertEqual(rxfe.state()['unwritten_reads'], {'0x90000404': 1})
        aux = AuxiliaryClockInit()
        aux.rxfe = rxfe
        aux.write(0x608, 4, 0x55)
        self.assertEqual(rxfe.values[0x90005608], 0x55)

    def test_outside_windows_stays_strict(self):
        bank = ClockCGCRegisters(0x90000000, 0)
        bank.rxfe = RXFELatches(0)
        self.assertFalse(bank.rxfe.owns(0x90000494))
        with self.assertRaises(UnsupportedRegister):
            bank.write(0x500, 4, 1)
        with self.assertRaises(UnsupportedRegister):
            bank.rxfe.read(0x90000404, 2)


if __name__ == '__main__':
    unittest.main()
