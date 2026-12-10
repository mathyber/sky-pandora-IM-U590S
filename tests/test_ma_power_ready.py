"""Yamaha MA power-ready status (Co 0x80) derived from the power control register Co 0x66."""
import unittest

from emulator.devices import ExternalCoPorts, UnsupportedRegister


def co_read(ports, address):
    ports.write(4, 1, address)
    return ports.read(6, 1)


def co_write(ports, address, value):
    ports.write(4, 1, address)
    ports.write(6, 1, value)


class MAPowerReadyTests(unittest.TestCase):
    def test_status_follows_vref_and_amp_power_bits(self):
        ports = ExternalCoPorts({0x66: 0xFF}, power_ready=True)
        self.assertEqual(co_read(ports, 0x80), 0x04)  # all off: amp-off done only
        co_write(ports, 0x66, 0xFE)                    # Vref on (machdep_PmEx_A_Vref waits bit 0)
        self.assertEqual(co_read(ports, 0x80), 0x05)
        co_write(ports, 0x66, 0xEE)                    # amp on (machdep_PmEx_A_Hp waits bit 1)
        self.assertEqual(co_read(ports, 0x80), 0x03)
        self.assertEqual(ports.state()['power_status_reads'], 3)

    def test_off_by_default_and_needs_control_hypothesis(self):
        with self.assertRaises(UnsupportedRegister):
            co_read(ExternalCoPorts({0x66: 0}), 0x80)
        with self.assertRaises(ValueError):
            ExternalCoPorts({7: 0x38}, power_ready=True)


    def test_hypotheses_added_after_resume_keep_guest_writes(self):
        ports = ExternalCoPorts({0x66: 0xFF})
        co_write(ports, 0x3F, 2)
        ports.add_hypotheses({0x3F: 0, 0x3C: 0})
        self.assertEqual((co_read(ports, 0x3F), co_read(ports, 0x3C)), (2, 0))


    def test_intermediate_register_select_read_write_back(self):
        ports = ExternalCoPorts({0x66: 0xFF}, host_status=True, intermediate_registers={0x38: 0})
        ports.write(0, 1, 0x38)          # machdep_WriteStatusFlagReg(0x38, 1)
        self.assertEqual(ports.read(2, 1), 0)
        ports.write(0, 1, 0x80)          # deselect
        ports.write(0, 1, 0x38)
        ports.write(2, 1, 0x01)          # MaDevDrv_WriteIntermediateReg
        ports.write(0, 1, 0x80)
        ports.write(0, 1, 0x38)
        self.assertEqual(ports.read(2, 1), 0x01)
        ports.write(0, 1, 0x80)
        ports.write(0, 1, 0x39)
        with self.assertRaises(UnsupportedRegister):
            ports.read(2, 1)
        with self.assertRaises(ValueError):
            ExternalCoPorts({0x66: 0}, host_status=True, intermediate_registers={3: 0})


if __name__ == '__main__':
    unittest.main()
