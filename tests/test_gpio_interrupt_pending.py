"""Secondary GPIO interrupt pending model used by the experimental touch press."""
import unittest

from emulator.devices import GPIOInterruptRegisters, SecondaryPICRegisters, UnsupportedRegister


class GPIOInterruptPendingTests(unittest.TestCase):
    def test_status_latch_enable_and_clear(self):
        pic = SecondaryPICRegisters()
        gpio = pic.gpio_interrupt
        with self.assertRaises(UnsupportedRegister):
            pic.read(0x5E8, 4)  # status is unknown without the option
        gpio.enable_pending()
        pic.write(0x5AC, 4, 0)
        pic.write(0x5A8, 4, 0)
        gpio.raise_pending(0x5E8, 0x400)
        self.assertEqual((pic.read(0x5E4, 4), pic.read(0x5E8, 4)), (0, 0x400))
        self.assertFalse(gpio.irq_pending())  # group 3 bit 10 not enabled
        pic.write(0x5AC, 4, 0x400)
        self.assertTrue(gpio.irq_pending())
        pic.write(0x598, 4, 0x400)  # HAL_gpioint_Clear
        self.assertEqual(pic.read(0x5E8, 4), 0)
        self.assertFalse(gpio.irq_pending())
        with self.assertRaises(UnsupportedRegister):
            pic.write(0x5E8, 4, 0)
        state = gpio.state()
        self.assertTrue(state['pending_state_modeled'])
        self.assertEqual(state['latched'], 1)

    def test_primary_block_is_not_modeled(self):
        with self.assertRaises(ValueError):
            GPIOInterruptRegisters().enable_pending()


if __name__ == '__main__':
    unittest.main()
