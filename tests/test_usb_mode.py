"""USBMODE write-then-readback subset."""
from copy import deepcopy
import unittest

from emulator.devices import USBStartupControl, UnsupportedRegister
from emulator.usb_phy import USBModeRegister


class USBModeTests(unittest.TestCase):
    def test_no_reset_value_and_write_readback(self):
        mode = USBModeRegister()
        with self.assertRaises(UnsupportedRegister):
            mode.read()
        mode.write(0x1A)  # Captured S0189128 value: device mode, SLOM, SDIS.
        self.assertEqual(mode.read(), 0x1A)
        self.assertEqual(mode.state()['controller_mode'], 'device')
        self.assertFalse(mode.state()['mode_effects_modeled'])

    def test_reserved_bits_and_unknown_mode_rejected_without_state_change(self):
        mode = USBModeRegister()
        mode.write(0x3)
        before = deepcopy(mode.state())
        for value in (0x40, 0x80000003, 0x1, 0x19, -1):
            with self.assertRaises(UnsupportedRegister):
                mode.write(value)
        self.assertEqual(mode.state(), before)

    def test_controller_routes_only_when_enabled(self):
        with self.assertRaises(UnsupportedRegister):
            USBStartupControl().write(0x1A8, 4, 0x1A)
        controller = USBStartupControl(mode_register=True)
        controller.write(0x1A8, 4, 0x1A)
        self.assertEqual(controller.read(0x1A8, 4), 0x1A)
        with self.assertRaises(UnsupportedRegister):
            controller.read(0x1A8, 2)
        self.assertEqual(controller.state()['mode_register']['writes'], [0x1A])


if __name__ == '__main__':
    unittest.main()
