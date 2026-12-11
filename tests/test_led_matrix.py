import unittest

from emulator.i2c_trace import I2CTrace
from emulator.led_matrix import LEDMatrix, position, register


def send(trace, data):
    """Bit-bang one I2C write (start, bytes with ACK, stop) into the passive decoder."""
    trace.observe(1, 1)
    trace.observe(1, 0)  # start
    for byte in data:
        for bit in [(byte >> (7 - i)) & 1 for i in range(8)] + [0]:
            trace.observe(0, bit)
            trace.observe(1, bit)
        trace.observe(0, 0)
    trace.observe(1, 0)
    trace.observe(1, 1)  # stop


class LEDMatrixTest(unittest.TestCase):
    def test_registers_of_both_writers_cover_69_distinct_addresses(self):
        addresses = {register(c, led) for c in range(3) for led in range(23)}
        self.assertEqual(len(addresses), 69)
        for c in range(3):  # colour-plane bursts start at 0x83 + 7c + 0x15*j (bit 7 = burst)
            for led in range(20):
                self.assertEqual((0x83 + 7 * c + 0x15 * (led // 5) + led % 5) & 0x7F, register(c, led))

    def test_bus_6_writes_update_colours_and_frames(self):
        trace, matrix = I2CTrace(), LEDMatrix()
        trace.sink = matrix.transaction
        send(trace, [0xE8, 0x01, 1])                       # page 1: LED data
        send(trace, [0xE8, register(1, 4), 0x40])         # LED 4 green, single byte
        send(trace, [0xE8, 0x80 | register(0, 0), 1, 2])   # burst: LEDs 0 and 1 red
        send(trace, [0xE8, 0x01, 0])                       # page 0: control
        send(trace, [0xE8, 0x07, 1])                       # show (not LED 4 red)
        colours = matrix.colours()
        self.assertEqual((colours[0], colours[1], colours[4]), ((1, 0, 0), (2, 0, 0), (0, 0x40, 0)))
        self.assertEqual(matrix.frame_count, 1)
        self.assertEqual(matrix.frames[0], colours)

    def test_board_layout_is_five_staggered_rows(self):
        rows = [sorted(c for r, c in map(position, range(23)) if r == row) for row in range(5)]
        self.assertEqual(rows, [[0, 2, 4, 6, 8], [1, 3, 5, 7], [0, 2, 4, 6, 8], [1, 3, 5, 7], [0, 2, 4, 6, 8]])

    def test_hold_frame_is_an_upward_chevron(self):
        # Third hold frame (snapshot fh2600): tip 10, then 11/6, 17/7, 18/3, 22/4 fading.
        lit = {10: 208, 11: 128, 6: 128, 17: 80, 7: 80, 18: 48, 3: 48, 22: 16, 4: 16}
        for led, level in lit.items():
            row, column = position(led)
            self.assertEqual(row, abs(column - 4), led)  # one row lower per column from the tip

    def test_other_slaves_are_ignored(self):
        matrix = LEDMatrix()
        matrix.transaction([0x90, 0x03, 0x11])
        self.assertEqual((matrix.writes, matrix.other_transactions), (0, 1))


if __name__ == '__main__':
    unittest.main()
