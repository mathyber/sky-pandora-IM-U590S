import unittest

from emulator.devices import ClockCGCRegisters, ClockGateInit, UnsupportedRegister


class WcdmaClockTests(unittest.TestCase):
    def test_wl1_enable_clocks_constant_stores(self):
        bank = ClockCGCRegisters(0x90001000, initial_word=0)
        for offset, value in ((0x904, 0), (0x900, 0), (0x870, 0x20)):
            bank.write(offset, 4, value)
        with self.assertRaises(UnsupportedRegister):
            bank.write(0x870, 4, 0x21)

    def test_stmr_event_words_read_back(self):
        gate = ClockGateInit()
        with self.assertRaises(UnsupportedRegister):
            gate.read(0x8B4, 4)  # never written
        gate.write(0x8B4, 4, 0)
        gate.write(0x8B4, 4, 0x01120034)
        self.assertEqual(gate.read(0x8B4, 4), 0x01120034)
        with self.assertRaises(UnsupportedRegister):
            gate.write(0x8B4, 4, 0x20000000)  # outside the table fields

    def test_stmr_firing_time_field_only(self):
        gate = ClockGateInit()
        gate.write(0x900, 4, 0x9500)
        self.assertEqual(gate.read(0x900, 4), 0x9500)
        with self.assertRaises(UnsupportedRegister):
            gate.write(0x93C, 4, 0x1)
        with self.assertRaises(UnsupportedRegister):
            gate.write(0x940, 4, 0)  # not a firing-time word
        self.assertEqual(gate.state()['stmr_event_writes'], 1)


    def test_stmr_latch_running_model(self):
        from emulator.devices import ClockGateInit, UnsupportedRegister
        gate = ClockGateInit()
        with self.assertRaises(UnsupportedRegister):
            gate.write(0x824, 4, 1)  # strict without the running model
        gate.stmr_clock = lambda: 1234
        with self.assertRaises(UnsupportedRegister):
            gate.read(0x830, 4)  # no latch yet
        gate.write(0x824, 4, 1)
        self.assertEqual(gate.read(0x830, 4), 1234)
        self.assertEqual(gate.state()['stmr_latches'], 1)
        gate.write(0x820, 4, 0)
        gate.write(0x808, 4, 4)
        with self.assertRaises(UnsupportedRegister):
            gate.write(0x808, 4, 5)
        self.assertEqual(len(gate.state()['stmr_command_writes']), 2)
        self.assertEqual(gate.read(0x80C, 4), 1234 // 8)


if __name__ == '__main__':
    unittest.main()
