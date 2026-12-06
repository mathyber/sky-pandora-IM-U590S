import unittest

from emulator.devices import UIMInitializationRegisters, UnsupportedRegister


class UIMNoCardTests(unittest.TestCase):
    def test_rx_watermark_and_status_only_with_no_card(self):
        default = UIMInitializationRegisters()
        with self.assertRaises(UnsupportedRegister):
            default.write(0x120, 4, 5)
        with self.assertRaises(UnsupportedRegister):
            default.read(0x108, 4)
        uim = UIMInitializationRegisters(no_card=True, status_word=0x0C)
        uim.write(0x120, 4, 5)
        uim.write(0x110, 4, 1)  # RX enable: still no ATR byte appears
        self.assertEqual(uim.read(0x108, 4) & 1, 0)
        self.assertEqual(uim.state()['status_reads'], 1)
        with self.assertRaises(UnsupportedRegister):
            uim.read(0x10C, 4)  # RX FIFO data is never produced

    def test_status_seed_validation(self):
        for kwargs in (dict(status_word=0x0C), dict(no_card=True, status_word=0x1),
                       dict(no_card=True, status_word=0x2), dict(no_card=True, status_word=0x100)):
            with self.assertRaises(ValueError):
                UIMInitializationRegisters(**kwargs)


if __name__ == '__main__':
    unittest.main()
