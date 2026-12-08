import unittest

from emulator.devices import ExternalCoPorts, UnsupportedRegister


def read_packet(device, address):
    """Byte sequence of _machdep_ReceiveData for an address below 0x4000."""
    device.write(0, 1, 3)
    if address < 0x80:
        device.write(2, 1, address | 0x80)
    else:
        device.write(2, 1, address & 0x7F)
        device.write(2, 1, (address >> 7) | 0x80)
    device.write(2, 1, 0x80)
    ready = device.read(0, 1)
    device.write(0, 1, 0x41)
    value = device.read(2, 1)
    device.write(0, 1, 0x80)
    return ready, value


class MAHostTests(unittest.TestCase):
    def test_status_idle_and_read_ready_after_packet(self):
        device = ExternalCoPorts({7: 0x38}, host_status=True, internal_registers={0xC0: 0x60, 0x1234: 0x11})
        self.assertEqual(device.read(0, 1), 0x03)
        self.assertEqual(read_packet(device, 0xC0), (0x43, 0x60))
        self.assertEqual(read_packet(device, 0x1234), (0x43, 0x11))
        self.assertEqual(device.read(0, 1), 0x03)
        self.assertEqual(device.state()['packet_reads'], [dict(address=0xC0, value=0x60), dict(address=0x1234, value=0x11)])

    def test_unknown_internal_register_stops(self):
        device = ExternalCoPorts({7: 0x38}, host_status=True, internal_registers={})
        with self.assertRaises(UnsupportedRegister):
            read_packet(device, 0x10)

    def test_unknown_packet_byte_stops(self):
        device = ExternalCoPorts(host_status=True)
        device.write(0, 1, 3)
        device.write(2, 1, 0x85)
        with self.assertRaises(UnsupportedRegister):
            device.write(2, 1, 0x81)

    def test_default_keeps_status_unknown(self):
        device = ExternalCoPorts({7: 0x38})
        with self.assertRaises(UnsupportedRegister):
            device.read(0, 1)
        with self.assertRaises(ValueError):
            ExternalCoPorts(internal_registers={0xC0: 0x60})  # needs host_status

    def test_co_registers_unchanged_with_host_status(self):
        device = ExternalCoPorts({7: 0x38}, host_status=True)
        device.write(4, 1, 7)
        self.assertEqual(device.read(6, 1), 0x38)


if __name__ == '__main__':
    unittest.main()
