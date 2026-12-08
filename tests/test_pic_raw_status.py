import unittest

from emulator.devices import EarlyInterruptRegisters, UnsupportedRegister


class PICRawStatusTests(unittest.TestCase):
    def test_raw_status_is_strict_by_default(self):
        with self.assertRaises(UnsupportedRegister):
            EarlyInterruptRegisters().read(0x474, 4)

    def test_raw_status_shows_only_the_modeled_request(self):
        irq = EarlyInterruptRegisters()
        irq.raw_status_from_model = True
        self.assertEqual(irq.read(0x474, 4), 0)
        irq.single_pending.request(15)
        self.assertEqual(irq.read(0x474, 4), 1 << 15)
        self.assertEqual(irq.state()['raw_status_0']['reads'], 2)


if __name__ == '__main__':
    unittest.main()
