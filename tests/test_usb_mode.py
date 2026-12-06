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


class USBPortscControlTests(unittest.TestCase):
    def test_masked_read_sees_only_written_control_fields(self):
        controller = USBStartupControl(controller_reset=True, portsc_controls=True)
        with self.assertRaises(UnsupportedRegister):
            controller.read_portsc_masked(1 << 23)  # Nothing written yet.
        controller.write(0x184, 4, 0x80000000)
        self.assertEqual(controller.read_portsc_masked(1 << 23) & (1 << 23), 0)
        self.assertEqual(controller.read_portsc_masked(0xC0000000) & 0xC0000000, 0x80000000)
        for mask in (0, 1, 0x00000004, 0xFFFFFFFF):  # Port status bits are not modeled.
            with self.assertRaises(UnsupportedRegister):
                controller.read_portsc_masked(mask)
        state = controller.state()['portsc']
        self.assertEqual(state['control_word'], 0x80000000)
        self.assertEqual([r['mask'] for r in state['masked_reads']], [1 << 23, 0xC0000000])
        self.assertFalse(state['port_status_bits_modeled'])

    def test_disabled_by_default(self):
        controller = USBStartupControl()
        controller.write(0x184, 4, 0x80000000)
        with self.assertRaises(UnsupportedRegister):
            controller.read_portsc_masked(1 << 23)


class USBPhyVendorWriteTests(unittest.TestCase):
    @staticmethod
    def command(controller, value):
        controller.write(0x170, 4, value)
        return controller.read(0x170, 4)

    def test_seeded_vendor_register_read_modify_write(self):
        controller = USBStartupControl(phy_registers={0x31: 0x00}, phy_vendor_writes=True)
        self.assertEqual((self.command(controller, 0x40310000) >> 8) & 0xFF, 0)
        self.command(controller, 0x6031000C)  # reset_controller: value | 0xC.
        self.assertEqual((self.command(controller, 0x40310000) >> 8) & 0xFF, 0x0C)
        self.assertEqual(controller.state()['phy_vendor_writes'], [dict(address=0x31, before=0, after=0x0C)])
        self.assertEqual(controller.state()['phy_registers_hypothesis'][0x31], 0)
        self.assertEqual(controller.state()['phy_register_values'][0x31], 0x0C)
        self.assertTrue(controller.state()['phy_register_writes_modeled'])

    def test_unseeded_or_non_vendor_writes_rejected(self):
        controller = USBStartupControl(phy_registers={0x31: 0, 0x15: 0}, phy_vendor_writes=True)
        for value in (0x6032000C, 0x6015000C):
            with self.assertRaises(UnsupportedRegister):
                controller.write(0x170, 4, value)
        with self.assertRaises(UnsupportedRegister):
            USBStartupControl(phy_registers={0x31: 0}).write(0x170, 4, 0x6031000C)
        with self.assertRaises(ValueError):
            USBStartupControl(phy_vendor_writes=True)


class USBHWDeviceTests(unittest.TestCase):
    def test_explicit_hwdevice_word_read_only(self):
        controller = USBStartupControl(hwdevice_word=0x21)
        value = controller.read(0x00C, 4)
        self.assertEqual(((value << 26) & 0xFFFFFFFF) >> 27 << 1, 32)  # tdi_4x_attach formula.
        state = controller.state()['hwdevice']
        self.assertEqual((state['device_endpoints'], state['device_capable'], state['reads']), (16, True, 1))
        with self.assertRaises(UnsupportedRegister):
            controller.read(0x00C, 2)
        with self.assertRaises(UnsupportedRegister):
            controller.write(0x00C, 4, 0x21)
        with self.assertRaises(UnsupportedRegister):
            USBStartupControl().read(0x00C, 4)
        for bad in (-1, 0x40, 0x100):
            with self.assertRaises(ValueError):
                USBStartupControl(hwdevice_word=bad)


class USBPortscStatusTests(unittest.TestCase):
    def test_full_read_combines_retained_controls_and_static_status(self):
        controller = USBStartupControl(portsc_controls=True, portsc_status=0)
        with self.assertRaises(UnsupportedRegister):
            controller.read(0x184, 4)  # Controls not written yet.
        controller.write(0x184, 4, 0x80000000)
        value = controller.read(0x184, 4)
        self.assertEqual(value, 0x80000000)
        self.assertEqual((value & 1, (value >> 6) & 1), (0, 0))  # ocd_get_state: CCS, FPR.
        self.assertEqual(controller.state()['portsc']['full_reads'], 1)
        connected = USBStartupControl(portsc_controls=True, portsc_status=0x1)
        connected.write(0x184, 4, 0x80000000)
        self.assertEqual(connected.read(0x184, 4), 0x80000001)

    def test_status_seed_validation(self):
        for kwargs in (dict(portsc_status=0), dict(portsc_controls=True, portsc_status=1 << 23),
                       dict(portsc_controls=True, portsc_status=-1)):
            with self.assertRaises(ValueError):
                USBStartupControl(**kwargs)
        controller = USBStartupControl(portsc_controls=True)
        controller.write(0x184, 4, 0x80000000)
        with self.assertRaises(UnsupportedRegister):
            controller.read(0x184, 4)


class USBAhbConfigTests(unittest.TestCase):
    def test_perf_boost_fields_only(self):
        controller = USBStartupControl(ahb_config={0x90: 0, 0x98: 0, 0x9C: 0})
        self.assertEqual(controller.read(0x98, 4), 0)
        controller.write(0x98, 4, 0x8)       # HprotMode = 2 (bits 3:2)
        controller.write(0x90, 4, 0x0)       # AhbBurstMode = 0
        controller.write(0x9C, 4, 0x20)      # TxBufCollision
        self.assertEqual(controller.state()['ahb_config']['words'], {'0x90': 0, '0x98': 8, '0x9c': 0x20})
        with self.assertRaises(UnsupportedRegister):
            controller.write(0x98, 4, 0x18)  # bit 4 is outside the known perf-boost fields
        with self.assertRaises(ValueError):
            USBStartupControl(ahb_config={0x94: 0})
        with self.assertRaises(UnsupportedRegister):
            USBStartupControl().read(0x98, 4)


class USBPortscMaskedStatusTests(unittest.TestCase):
    def test_masked_reader_sees_static_line_state_only_with_status_seed(self):
        controller = USBStartupControl(portsc_controls=True, portsc_status=0)
        controller.write(0x184, 4, 0x80000000)
        self.assertEqual(controller.read_portsc_masked(0xC00) & 0xC00, 0)  # LS = SE0
        bare = USBStartupControl(portsc_controls=True)
        bare.write(0x184, 4, 0x80000000)
        with self.assertRaises(UnsupportedRegister):
            bare.read_portsc_masked(0xC00)


class USBLowPowerEntryTests(unittest.TestCase):
    def test_interface_control_write_set_clear_aliases(self):
        controller = USBStartupControl(phy_registers={0x14: 0}, phy_interface_control=0x08)
        controller.write(0x170, 4, 0x40140000)
        controller.write(0x170, 4, 0x60090008)  # clear ClockSuspendM
        self.assertEqual(controller.interface_control.value, 0)
        controller.write(0x170, 4, 0x60080004)
        controller.write(0x170, 4, 0x40070000)
        self.assertEqual(controller.viewport_events[-1]['data'], 0x04)
        with self.assertRaises(ValueError):
            USBStartupControl(phy_registers={0x07: 0}, phy_interface_control=0)

    def test_portsc_phcd_setbits_only_with_status_seed(self):
        controller = USBStartupControl(portsc_controls=True, portsc_status=0)
        controller.write(0x184, 4, 0x80000000)
        controller.write(0x184, 4, 0x80000000 | 1 << 23)
        self.assertEqual(controller.read_portsc_masked(1 << 23) & 1 << 23, 1 << 23)
        with self.assertRaises(UnsupportedRegister):
            controller.write(0x184, 4, 0x80800000 | 1 << 7)  # SUSP still not modeled

    def test_usbcmd_vendor_bits_after_reset(self):
        controller = USBStartupControl(controller_reset=True, lpm_command_bits=True)
        controller.write(0x140, 4, 2)
        self.assertEqual(controller.read(0x140, 4), 2)
        self.assertEqual(controller.read(0x140, 4), 0)
        controller.write(0x140, 4, 1 << 30)
        controller.write(0x140, 4, 1 << 30 | 1 << 29)
        self.assertEqual(controller.read(0x140, 4), 0x60000000)
        for bad in (1, 1 << 29):  # run bit, or dropping an already-set vendor bit
            with self.assertRaises(UnsupportedRegister):
                controller.write(0x140, 4, bad)
        with self.assertRaises(ValueError):
            USBStartupControl(lpm_command_bits=True)
