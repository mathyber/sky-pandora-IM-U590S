"""Passive model of the RGB dot-LED driver under the screen (bit-banged I2C bus 6).

Bus table 0x030F2E60: bus 6 = GPIO bank 5, SCL 0x80, SDA 0x100 (decoded by I2CTrace).
led_matrix_i2c_write_byte (0x002389B4) addresses the driver as 0xE8 (7-bit 0x74).
Register byte: bit 7 = burst (auto-increment), bits 0-6 = address. Both writers agree on the
data layout of 23 RGB LEDs, colour c = 0 R, 1 G, 2 B:
- led_matrix_disp_enhanced_update (0x00238EB8), value index 3*led + c:
  address = 3 + led + 7c + 16*(led // 5) for LEDs 0-20, 0x59 + 7c and 0x5B + 7c for 21, 22;
- the colour-plane writer 0x00258DB8: 5-byte bursts from 0x83 + 7c + 0x15*j, then 0x57/0x59/0x5B + 7c.
Every update starts with 0x01 = 1, 0x02 = 0 and ends with 0x01 = 0, 0x08 = 1, 0x07 = 1. Address
0x07 is also the red byte of LED 4, so 0x01 is taken as a page select: LED data on page 1,
control on page 0, and a page-0 write of 0x07 as "show the frame". The chip type and the
meaning of the control registers are not established.
"""
ADDRESS_BYTE = 0xE8
LED_COUNT = 23
PAGE_REGISTER, DATA_PAGE, FRAME_REGISTER = 0x01, 1, 0x07
MAX_FRAMES = 256


def position(led):
    """(row 0-4 top to bottom, column 0-8) on the board: five staggered rows of 5, 4, 5, 4, 5.

    Derived from the hold animation (frames shift by -2 indices per step along 9 columns of
    3, 2, 3, ... LEDs): driver index 5k + j sits in row j, column 2k + (j odd); 20-22 are the
    last column. Arrow direction (index 14 = bottom) and left/right are an assumption.
    """
    if led < 20:
        group, row = divmod(led, 5)
        return row, 2 * group + row % 2
    return 2 * (led - 20), 8


def register(colour, led):
    if led <= 20:
        return 3 + led + 7 * colour + 16 * (led // 5)
    return 0x59 + 7 * colour + 2 * (led - 21)


class LEDMatrix:
    def __init__(self):
        self.registers = {}  # (page, address) -> last byte
        self.page = 0
        self.writes = 0
        self.other_transactions = 0
        self.frames = []  # colours at each write of FRAME_REGISTER (first MAX_FRAMES)
        self.frame_count = 0

    def transaction(self, data):
        """One finished I2C write: address byte, register byte, data bytes."""
        if len(data) < 3 or data[0] != ADDRESS_BYTE:
            self.other_transactions += 1
            return
        address = data[1] & 0x7F
        if address == PAGE_REGISTER:
            self.page = data[2]
        else:
            for offset, value in enumerate(data[2:]):
                self.registers[(self.page, (address + offset) & 0x7F)] = value
        self.writes += 1
        if address == FRAME_REGISTER and self.page != DATA_PAGE:
            self.frame_count += 1
            if len(self.frames) < MAX_FRAMES:
                self.frames.append(self.colours())

    def colours(self):
        """[(r, g, b)] for the 23 LEDs as last written (0 where never written)."""
        return [tuple(self.registers.get((DATA_PAGE, register(c, led)), 0) for c in range(3))
                for led in range(LED_COUNT)]

    def state(self):
        return dict(address_byte=ADDRESS_BYTE, writes=self.writes, other_transactions=self.other_transactions,
                    page=self.page, registers={f'{p}:{a:#04x}': v for (p, a), v in sorted(self.registers.items())},
                    colours=self.colours(), frame_count=self.frame_count, frames=self.frames,
                    chip_and_control_registers_known=False)
