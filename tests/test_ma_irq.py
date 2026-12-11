"""Experimental Yamaha MA interrupt model (--ma-irq) and primary-block GPIO pending state."""
import unittest

from emulator.devices import ExternalCoPorts, GPIOInterruptRegisters


def select(ports, index):
    ports.write(0, 1, index)


def intermediate_write(ports, index, value):
    select(ports, index)
    ports.write(2, 1, value)
    select(ports, 0x80)


def make_ports(now):
    ports = ExternalCoPorts({0x66: 0xFF}, host_status=True,
                            intermediate_registers={0x11: 0, 0x12: 0, 0x16: 0, 0x26: 0})
    ports.enable_irq(100, lambda: now[0])
    return ports


class MAInterruptTest(unittest.TestCase):
    def test_needs_intermediate_model_and_positive_delay(self):
        with self.assertRaises(ValueError):
            ExternalCoPorts({0x66: 0}, host_status=True).enable_irq(100, lambda: 0)
        ports = ExternalCoPorts({0x66: 0}, host_status=True, intermediate_registers={0x11: 0})
        with self.assertRaises(ValueError):
            ports.enable_irq(0, lambda: 0)

    def test_fifo_flag_follows_drain_delay_and_enable(self):
        now = [0]
        ports = make_ports(now)
        intermediate_write(ports, 0x11, 0x80)  # ControlInterrupt: FIFO interrupt on
        now[0] = 99
        self.assertFalse(ports.irq_asserted())
        now[0] = 100
        self.assertTrue(ports.irq_asserted())
        select(ports, 0)                       # machdep_IntHandler: flags 0..7
        self.assertEqual(ports.read(2, 1), 0x80)
        select(ports, 0x80)
        intermediate_write(ports, 0x11, 0x00)  # end of sequence: FIFO interrupt off
        now[0] = 1000
        self.assertFalse(ports.irq_asserted())

    def test_end_packet_raises_soft_int3_and_stops_sequencer(self):
        now = [0]
        ports = make_ports(now)
        intermediate_write(ports, 0x12, 0x08)  # SoftInt3 enabled
        intermediate_write(ports, 0x26, 0x01)  # sequencer started
        select(ports, 1)                       # machdep_SendDelayedPacket
        for byte in (0x80, 0x59, 0x83, 0xFF,   # end marker: 0x1D9 = 0x7F
                     0x80, 0x60, 0x83, 0x81):  # MaSndDrv_UpdateSequence end packet: 0x1E0 = 1
            ports.write(2, 1, byte)
        select(ports, 0x80)
        self.assertFalse(ports.irq_asserted())
        now[0] = 200
        self.assertTrue(ports.irq_asserted())
        select(ports, 0x10)                    # flags 8..15
        self.assertEqual(ports.read(2, 1), 0x08)
        ports.write(2, 1, 0x08)                # written bits clear
        select(ports, 0x80)
        self.assertFalse(ports.irq_asserted())
        select(ports, 0x16)
        self.assertEqual(ports.read(2, 1), 0x7F)
        select(ports, 0x80)
        select(ports, 0x26)
        self.assertEqual(ports.read(2, 1) & 1, 0)

    def test_other_delayed_registers_raise_nothing(self):
        now = [0]
        ports = make_ports(now)
        intermediate_write(ports, 0x12, 0xFF)
        select(ports, 1)
        for byte in (0x80, 0x58, 0x83, 0x85):  # user event register 0x1D8
            ports.write(2, 1, byte)
        select(ports, 0x80)
        now[0] = 500
        self.assertFalse(ports.irq_asserted())

    def test_primary_gpio_pending_group1(self):
        gpio = GPIOInterruptRegisters()
        gpio.enable_pending()
        gpio.write(0x5A4, 4, 0x40)             # HAL_gpioint_Enable GPIO 38
        self.assertFalse(gpio.irq_pending())
        gpio.raise_pending(0x5E0, 0x40)
        self.assertTrue(gpio.irq_pending())
        self.assertEqual(gpio.read(0x5E0, 4), 0x40)
        gpio.write(0x590, 4, 0x40)             # HAL_gpioint_Clear
        self.assertFalse(gpio.irq_pending())


if __name__ == '__main__':
    unittest.main()
