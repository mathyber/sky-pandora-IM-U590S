import unittest

from emulator.devices import EarlyInterruptRegisters, UnsupportedRegister
from emulator.i2c_slaves import I2CSlaveBus, TSC2007


def two_byte_read(device):
    """i2c_read: address+R, read_bytes(1) writes LAST before byte 0, read_last, flush read."""
    device.write(0xA44, 4, 0x100 | 0x91)
    assert device.read(0xA4C, 4) & 2
    device.write(0xA44, 4, 0x200)
    first = device.read(0xA50, 4)
    assert device.read(0xA4C, 4) & 2
    second = device.read(0xA50, 4)
    assert device.read(0xA4C, 4) & 2 == 0
    device.read(0xA50, 4)  # discarded flush read
    return first, second


class TSC2007SlaveTests(unittest.TestCase):
    def test_conversion_bytes_and_transfer_end(self):
        device = EarlyInterruptRegisters(i2c_status_word=0, i2c_tsc2007_result=0xABC)
        device.write(0xA44, 4, 0x100 | 0x90)
        device.write(0xA44, 4, 0x2D0)  # measure-Y command, last byte
        self.assertEqual(two_byte_read(device), (0xAB, 0xC0))
        state = device.state()['i2c_slaves']
        self.assertEqual(state['slaves'][0]['commands'], [0xD0])
        self.assertEqual((state['data_reads'], state['flush_reads']), (2, 1))
        with self.assertRaises(UnsupportedRegister):
            device.read(0xA50, 4)  # only one flush read per transfer

    def test_touch_returns_one_conversion_per_command_until_release(self):
        device = EarlyInterruptRegisters(i2c_status_word=0, i2c_tsc2007_result=0)
        tsc = device.i2c_slaves.slaves[0x48]
        tsc.press(0x991, 0x7F9, 0x200, 0x800)

        def measure(command):
            device.write(0xA44, 4, 0x100 | 0x90)
            device.write(0xA44, 4, 0x200 | command)
            return two_byte_read(device)
        self.assertEqual(measure(0xC0), (0x99, 0x10))  # X
        self.assertEqual(measure(0xD0), (0x7F, 0x90))  # Y
        self.assertEqual(measure(0xE0), (0x20, 0x00))  # Z1
        self.assertEqual(measure(0xF0), (0x80, 0x00))  # Z2
        tsc.release()
        self.assertEqual(measure(0xC0), (0, 0))
        with self.assertRaises(ValueError):
            tsc.press(0x1000, 0, 0, 0)

    def test_other_addresses_never_fill_the_read_buffer(self):
        bus = I2CSlaveBus([TSC2007(0)])
        bus.on_write(0x100 | 0x93)  # 0x49 read
        self.assertEqual(bus.status_bits(), 0)
        with self.assertRaises(UnsupportedRegister):
            bus.read_data()

    def test_disabled_by_default_and_validated(self):
        with self.assertRaises(UnsupportedRegister):
            EarlyInterruptRegisters(i2c_status_word=0).read(0xA50, 4)
        for kwargs in (dict(i2c_tsc2007_result=0), dict(i2c_status_word=2, i2c_tsc2007_result=0),
                       dict(i2c_status_word=0, i2c_tsc2007_result=0x1000)):
            with self.assertRaises(ValueError):
                EarlyInterruptRegisters(**kwargs)


if __name__ == '__main__':
    unittest.main()
