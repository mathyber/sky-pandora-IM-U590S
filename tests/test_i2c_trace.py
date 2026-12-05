"""Passive decoding of GPIO-driven I2C, including ACK and repeated starts."""
import unittest
from emulator.i2c_trace import I2CTrace
from emulator.devices import EarlyInterruptRegisters


class I2CTraceTests(unittest.TestCase):
    def byte(self, trace, value, ack=True):
        for bit in [int(bool(value & (1 << i))) for i in range(7, -1, -1)]+[int(not ack)]:
            trace.observe(0, bit)
            trace.observe(1, bit)
            trace.observe(0, bit)

    def test_bytes_ack_nack_and_repeated_start(self):
        trace = I2CTrace()
        trace.observe(1, 1)
        trace.observe(1, 0)
        self.byte(trace, 0xA0)
        self.byte(trace, 0x12, ack=False)
        trace.observe(0, 1)
        trace.observe(1, 1)
        trace.observe(1, 0)
        self.byte(trace, 0xA1)
        trace.observe(0, 0)
        trace.observe(1, 0)
        trace.observe(1, 1)
        self.assertEqual(trace.transactions[0]['bytes'], [0xA0, 0x12])
        self.assertEqual(trace.transactions[0]['acknowledgements'], [True, False])
        self.assertEqual(trace.transactions[0]['end'], 'repeated_start')
        self.assertEqual(trace.transactions[1]['bytes'], [0xA1])
        self.assertEqual(trace.transactions[1]['end'], 'stop')

    def test_gpio_observation_preserves_input_hypothesis(self):
        gpio = EarlyInterruptRegisters(gpio_setup=True, gpio_input_bits={5: 0})
        gpio.write(0x91C, 4, 0x180)
        gpio.write(0x90C, 4, 0x180)
        gpio.write(0x90C, 4, 0x80)  # START
        for bit in [1, 0, 1, 0, 0, 0, 0, 0, 0]:
            gpio.write(0x90C, 4, bit*0x100)
            gpio.write(0x90C, 4, bit*0x100+0x80)
            gpio.write(0x90C, 4, bit*0x100)
        gpio.write(0x90C, 4, 0x80)
        gpio.write(0x90C, 4, 0x180)
        self.assertEqual(gpio.led_i2c_trace.transactions[0]['bytes'], [0xA0])
        self.assertEqual(gpio.read(0x940, 4), 0x180)
