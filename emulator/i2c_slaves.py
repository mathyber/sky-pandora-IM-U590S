"""Explicit I2C slave models behind the hardware I2C master (0x80000A44 window).

Only what the guest observably needs is modeled: a slave address, the read-buffer-full
condition while a read is open, and the bytes it returns. Timing, clock stretching and
NACK behaviour are not modeled.
"""
from .devices import UnsupportedRegister


class TSC2007:
    """TI TSC2007 touch controller at 0x48: every conversion returns one 12-bit seed.

    Datasheet read format: two bytes, D11..D4 then D3..D0 in the high nibble. A seed of 0
    gives Z1 = 0, which the Linux tsc2007 driver treats as pen up.
    """
    ADDRESS = 0x48

    # Datasheet command bits C3..C0 (byte >> 4): measure X, Y, Z1, Z2.
    MEASURE_X, MEASURE_Y, MEASURE_Z1, MEASURE_Z2 = 0xC, 0xD, 0xE, 0xF

    def __init__(self, result):
        if not 0 <= result <= 0xFFF:
            raise ValueError('TSC2007 conversion result must be 12-bit')
        self.result = result
        self.commands = []
        self.bytes_returned = 0
        self.function = None
        self.touch = None  # {function: 12-bit result} while an experimental touch is held

    def press(self, x, y, z1, z2):
        values = {self.MEASURE_X: x, self.MEASURE_Y: y, self.MEASURE_Z1: z1, self.MEASURE_Z2: z2}
        if not all(isinstance(v, int) and 0 <= v <= 0xFFF for v in values.values()):
            raise ValueError('TSC2007 touch conversions must be 12-bit')
        self.touch = values

    def release(self):
        self.touch = None

    def command(self, byte):
        self.function = byte >> 4
        if len(self.commands) < 128:
            self.commands.append(byte)

    def byte(self, index):
        self.bytes_returned += 1
        result = self.touch.get(self.function, self.result) if self.touch else self.result
        return result >> 4 if index % 2 == 0 else (result & 0xF) << 4

    def state(self):
        return dict(address=self.ADDRESS, result_hypothesis=self.result, commands=self.commands,
                    bytes_returned=self.bytes_returned, power_down_or_timing_modeled=False,
                    touch=self.touch, pen_irq_modeled=False)  # the pen IRQ is a GPIO model


class I2CSlaveBus:
    """Read side of the master: RD_BUF_FULL while a read to a modeled slave is open."""
    RD_BUF_FULL = 0x2

    def __init__(self, slaves):
        self.slaves = {slave.ADDRESS: slave for slave in slaves}
        self.active = None  # [slave, next byte index, reads left after LAST_BYTE or None]
        self.data_reads = 0
        self.last_byte = None  # READ_DATA after a finished transfer: discarded flush read in i2c_read_last
        self.flush_reads = 0

    def on_write(self, value):
        byte = value & 0xFF
        if value & 0x100:
            slave = self.slaves.get(byte >> 1)
            self.active = [slave, 0, None] if slave is not None and byte & 1 else None
            self.target = slave if slave is not None and not byte & 1 else None
            return
        if self.active is not None:
            if value != 0x200:
                raise UnsupportedRegister(f'I2C write {value:#x} during an open read')
            if self.active[2] is not None:
                raise UnsupportedRegister('Second I2C LAST_BYTE during one read')
            # i2c-msm pattern: LAST_BYTE is written while one byte sits in the buffer,
            # so exactly two more READ_DATA reads end the transfer.
            self.active[2] = 2
            return
        if getattr(self, 'target', None) is not None:
            self.target.command(byte)

    def status_bits(self):
        return self.RD_BUF_FULL if self.active is not None else 0

    def read_data(self):
        if self.active is None:
            if self.last_byte is None:
                raise UnsupportedRegister('I2C READ_DATA without an open read to a modeled slave')
            value, self.last_byte = self.last_byte, None  # one flush read per transfer
            self.flush_reads += 1
            return value
        slave, index, left = self.active
        value = slave.byte(index)
        self.data_reads += 1
        left = None if left is None else left - 1
        self.active = None if left == 0 else [slave, index + 1, left]
        self.last_byte = value if self.active is None else None
        return value

    def state(self):
        return dict(slaves=[slave.state() for slave in self.slaves.values()], data_reads=self.data_reads,
                    flush_reads=self.flush_reads, flush_returns_last_byte_assumed=True,
                    read_open=self.active is not None, nack_modeled=False)
