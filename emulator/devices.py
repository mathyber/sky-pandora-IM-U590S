"""Narrow early-boot register models inferred from the guest's own code."""
import struct
from .i2c_trace import I2CTrace


class UnsupportedRegister(ValueError):
    pass


class SDCCController:
    """SDCC register subset used by S0189128 HAL initialization.

    Reset control words are explicit zero hypotheses when this model is enabled.
    Unknown words, active commands and data transfers stop rather than succeed silently.
    """
    base, size = 0x50000000, 0x1000
    POWER, CLOCK, ARGUMENT, COMMAND = 0x00, 0x04, 0x08, 0x0C
    DATA_TIMER, DATA_LENGTH, DATA_CONTROL = 0x24, 0x28, 0x2C
    STATUS, CLEAR, MASK0, MASK1 = 0x34, 0x38, 0x3C, 0x40

    # PL180/MMCI-compatible bits, confirmed by HAL_sdcc_StatusCheckFlag/StatusClear tables.
    CMD_INDEX, CMD_RESPONSE, CMD_LONG, CMD_ENABLE = 0x3F, 0x40, 0x80, 0x400
    CMD_TIMEOUT, CMD_SENT = 0x04, 0x80

    def __init__(self, no_card=False):
        self.values = {offset: 0 for offset in (self.POWER, self.CLOCK, self.ARGUMENT,
            self.COMMAND, self.DATA_TIMER, self.DATA_LENGTH, self.DATA_CONTROL, self.MASK0, self.MASK1)}
        self.status = 0
        self.writes = []
        self.no_card = no_card
        self.commands = []
        self.command_count = 0

    def read(self, offset, size):
        if size != 4:
            raise UnsupportedRegister(f'Unsupported SDCC read {offset:#x}/{size}')
        if offset == self.STATUS:
            return self.status
        if offset not in self.values:
            raise UnsupportedRegister(f'Unknown SDCC read {offset:#x}/{size}')
        return self.values[offset]

    def write(self, offset, size, value):
        if size != 4 or offset not in (*self.values, self.CLEAR):
            raise UnsupportedRegister(f'Unknown SDCC write {offset:#x}/{size}')
        if len(self.writes) < 128:
            self.writes.append(dict(offset=offset, value=value))
        if offset == self.CLEAR:
            self.status &= ~value
            return
        if offset == self.COMMAND and value & self.CMD_ENABLE:
            if not self.no_card or value & ~0x7FF or value & 0x300:
                raise UnsupportedRegister(f'SDCC active command {value:#x}, argument {self.values[self.ARGUMENT]:#x}')
            # Empty slot: commands expecting a response time out, others complete as sent.
            result = self.CMD_TIMEOUT if value & self.CMD_RESPONSE else self.CMD_SENT
            self.status |= result
            self.command_count += 1
            if len(self.commands) < 128:
                self.commands.append(dict(index=value & self.CMD_INDEX, command=value,
                                          argument=self.values[self.ARGUMENT],
                                          result='timeout' if result == self.CMD_TIMEOUT else 'sent'))
        if offset == self.DATA_CONTROL and value & 1:
            raise UnsupportedRegister('SDCC data transfer is not modeled')
        self.values[offset] = value

    def state(self):
        return dict(registers=self.values, status=self.status, first_writes=self.writes,
                    reset_control_words_assumed_zero=True, idle_status_assumed_zero=True,
                    card_modeled=False, commands_modeled=self.no_card,
                    no_card_hypothesis=self.no_card, command_count=self.command_count,
                    commands=self.commands, data_transfers_modeled=False)


class MiscClockControl:
    """Observed 9-bit clock control latch; no frequency/PLL/status simulation."""
    def __init__(self, initial=None):
        if initial is not None and not 0 <= initial <= 0x1FF:
            raise ValueError('Misc clock initial value must fit nine bits')
        self.initial = self.value = initial
        self.reads = self.writes = 0

    def read(self, size):
        if size != 4 or self.value is None:
            raise UnsupportedRegister('Unknown misc clock initial value or unsupported width')
        self.reads += 1
        return self.value

    def write(self, size, value):
        if size != 4 or value & ~0x1FF:
            raise UnsupportedRegister('Unsupported misc clock control write')
        self.value = value
        self.writes += 1

    def state(self):
        return dict(initial_value_hypothesis=self.initial, value=self.value,
                    reads=self.reads, writes=self.writes, frequencies_modeled=False,
                    pll_lock_modeled=False)


class ClockBootControl:
    """Observed clock words; initial retained bits are an explicit profile."""
    retained_mask = 0x00160000

    def __init__(self, retained_bits=None):
        if retained_bits is not None and (retained_bits < 0 or retained_bits & ~self.retained_mask):
            raise ValueError('Clock boot bits must fit mask 0x00160000')
        self.initial_bits = retained_bits
        # AMSS masks word 0 before use. Word 4's first read is overwritten by
        # an immediate literal load; zero is a representative, not measured reset.
        self.values = {} if retained_bits is None else {0: retained_bits, 4: 0, 0x158: 0}
        self.reads = self.writes = 0

    def read(self, offset, size):
        if size != 4 or offset not in self.values:
            raise UnsupportedRegister(f'Unknown clock boot word {offset:#x}/{size}')
        self.reads += 1
        return self.values[offset]

    def write(self, offset, size, value):
        if size != 4 or offset not in (0, 4, 0x158) or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister(f'Unsupported clock boot write {offset:#x}/{value:#x}')
        self.values[offset] = value
        self.writes += 1

    def state(self):
        return dict(retained_bits_hypothesis=self.initial_bits, retained_mask=self.retained_mask,
                    initial_word4_representative=0 if self.initial_bits is not None else None,
                    initial_word158_representative=0 if self.initial_bits is not None else None,
                    registers=self.values, reads=self.reads, writes=self.writes,
                    frequencies_modeled=False, pll_lock_modeled=False)


class PLLRegisters:
    """PLL mode/configuration readback inferred from original clock drivers."""
    modes = (0x30, 0x4C, 0x68, 0x84)

    def __init__(self, initial_mode=None):
        if initial_mode is not None and not 0 <= initial_mode <= 15:
            raise ValueError('PLL initial mode must fit four bits')
        self.initial_mode = initial_mode
        self.offsets = {mode+delta for mode in self.modes for delta in (0, 4, 8, 12, 16, 20)}
        self.values = {} if initial_mode is None else {mode: initial_mode for mode in self.modes}
        self.reads = self.writes = 0
        self.mode_history = []

    def read(self, offset, size):
        if size != 4 or offset not in self.values:
            raise UnsupportedRegister(f'Unknown PLL register value {offset:#x}/{size}')
        self.reads += 1
        return self.values[offset]

    def write(self, offset, size, value):
        if size != 4 or offset not in self.offsets or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister(f'Unsupported PLL register write {offset:#x}/{value:#x}')
        if offset in self.modes and value & ~15:
            raise UnsupportedRegister('PLL mode supports only the observed four bits')
        self.values[offset] = value
        self.writes += 1
        if offset in self.modes and len(self.mode_history) < 128:
            self.mode_history.append(dict(offset=offset, value=value))

    def state(self):
        return dict(initial_mode_hypothesis=self.initial_mode, registers=self.values,
                    reads=self.reads, writes=self.writes, mode_history=self.mode_history,
                    readback_only=True, lock_status_modeled=False, frequencies_modeled=False)


class MCLKRegisters:
    """Observed MCLK plan words; initial contents require an explicit hypothesis."""
    initial_offsets = (0x104, 0x108, 0x21C)
    offsets = initial_offsets + (0x118, 0x13C, 0x200)
    divider_preserved_mask = 0x3FFFFFC0

    def __init__(self, initial_word=None, divider_bits=None):
        if initial_word is not None and not 0 <= initial_word <= 0xFFFFFFFF:
            raise ValueError('MCLK initial word must fit 32 bits')
        if divider_bits is not None and (divider_bits < 0 or divider_bits & ~self.divider_preserved_mask):
            raise ValueError('MCLK divider bits must fit mask 0x3FFFFFC0')
        self.initial_word = initial_word
        self.divider_bits = divider_bits
        self.values = {} if initial_word is None else dict.fromkeys(self.initial_offsets, initial_word)
        if divider_bits is not None:
            self.values[0x118] = divider_bits
        self.reads = self.writes = 0
        self.switch_commands = []

    def read(self, offset, size):
        if size != 4 or offset not in self.values or offset == 0x200:
            raise UnsupportedRegister(f'Unknown MCLK register {offset:#x}/{size}')
        self.reads += 1
        return self.values[offset]

    def write(self, offset, size, value):
        if size != 4 or offset not in self.offsets or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister(f'Unsupported MCLK write {offset:#x}/{value:#x}')
        if offset == 0x118 and value & 0xC0000000:
            raise UnsupportedRegister('Unsupported high MCLK divider bits')
        if offset == 0x200:
            if value not in (0, 1):
                raise UnsupportedRegister('Unsupported MCLK switch command')
            if len(self.switch_commands) < 64:
                self.switch_commands.append(value)
        self.values[offset] = value
        self.writes += 1

    def state(self):
        return dict(initial_word_hypothesis=self.initial_word, divider_bits_hypothesis=self.divider_bits,
                    divider_preserved_mask=self.divider_preserved_mask, registers=self.values,
                    reads=self.reads, writes=self.writes, switch_commands=self.switch_commands,
                    switch_status_modeled=False, frequencies_modeled=False)


class ClockInversionRegisters:
    """Two observed inversion control words, with no modeled signal waveform."""
    offsets = (0x124, 0x128)

    def __init__(self, initial_word=None):
        if initial_word is not None and not 0 <= initial_word <= 0xFFFFFFFF:
            raise ValueError('Clock inversion initial word must fit 32 bits')
        self.initial_word = initial_word
        self.values = {} if initial_word is None else dict.fromkeys(self.offsets, initial_word)
        self.reads = self.writes = 0

    def read(self, offset, size):
        if size != 4 or offset not in self.values:
            raise UnsupportedRegister(f'Unknown clock inversion word {offset:#x}/{size}')
        self.reads += 1
        return self.values[offset]

    def write(self, offset, size, value):
        if size != 4 or offset not in self.offsets or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister(f'Unsupported clock inversion write {offset:#x}/{value:#x}')
        self.values[offset] = value
        self.writes += 1

    def state(self):
        return dict(initial_word_hypothesis=self.initial_word, registers=self.values,
                    reads=self.reads, writes=self.writes, physical_inversion_modeled=False)


class MemoryRefreshRegisters:
    """Observed MPMC refresh programming; backing RAM has no retention model."""
    base = 0x80001000
    size = 0x1000

    def __init__(self):
        self.value = None
        self.writes = 0

    def write(self, offset, size, value):
        if offset != 0x24 or size != 4 or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister(f'Unsupported MPMC refresh write {offset:#x}/{value:#x}')
        self.value = value
        self.writes += 1

    def read(self, offset, size):
        raise UnsupportedRegister(f'Unknown MPMC refresh read {offset:#x}/{size}')

    def state(self):
        return dict(programmed_value=self.value, writes=self.writes,
                    refresh_intervals_modeled=False, dram_retention_modeled=False)


class HwMiscControl:
    """hw_misc_ctl_init words 0x90005808/80C/830; initial preserved bits are a hypothesis."""
    preserved = {0x808: 0x00FFCD87, 0x80C: 0x30000000}
    offsets = (0x808, 0x80C, 0x830, 0x814)
    # hw_tx_pc_dac_sleep (0x02DE7224): +0x814 receives only constant 0/1 stores.
    constant_words = {0x814: (0, 1)}

    def __init__(self, initial_word=None):
        if initial_word is not None and not 0 <= initial_word <= 0xFFFFFFFF:
            raise ValueError('hw_misc initial word must fit 32 bits')
        self.initial_word = initial_word
        self.values = {}
        self.reads = self.writes = 0
        self.discarded_reads = 0

    def read(self, offset, size, discarded=False):
        if size != 4 or offset not in self.offsets:
            raise UnsupportedRegister(f'Unknown hw_misc read {offset:#x}/{size}')
        if offset in self.values:
            self.reads += 1
            return self.values[offset]  # last guest write, modeled readback
        if discarded and offset == 0x830 and self.initial_word is not None:
            self.discarded_reads += 1
            self.reads += 1
            return 0  # overwritten by MOVS before the original STR
        if offset in self.preserved and self.initial_word is not None and not discarded:
            self.reads += 1
            return self.initial_word & self.preserved[offset]  # cleared bits represented by zero
        raise UnsupportedRegister(f'Unknown initial hw_misc word {offset:#x}')

    def write(self, offset, size, value):
        if size != 4 or offset not in self.offsets or self.initial_word is None or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister(f'Unknown hw_misc write {offset:#x}/{size}')
        if offset in self.constant_words and value not in self.constant_words[offset]:
            raise UnsupportedRegister(f'Unobserved hw_misc value {offset:#x}={value:#x}')
        self.values[offset] = value
        self.writes += 1

    def state(self):
        return dict(initial_word_hypothesis=self.initial_word, preserved_masks=self.preserved,
                    registers=self.values, reads=self.reads, writes=self.writes,
                    discarded_reads=self.discarded_reads, readback_after_write_modeled=True,
                    hardware_effects_modeled=False)


class AuxSSBIChannels:
    """Write-only SSBI-like channel fields 0x90005580+n*0x28 (n=0..2) and 0x90005600/604 from AMSS 0x00FC1EC4.

    +0/+4/+0xC receive constant 1, +0x18 receives 0x14E5; +8 and 0x604 receive
    RAM-shadow values. No readback, transfers or interrupts are modeled.
    """
    constants = {0x0: (1,), 0x4: (1,), 0xC: (1,), 0x18: (0x14E5,)}
    shadow_fields = (0x8,)
    # Transfer words (AMSS 0x00FC2184 write / 0x00FC22CE read with bit 4 of the channel word set):
    # 0x60C and 0x610 receive 1 << (n+2) before each command, CMD at +0x10, done bits in 0x614
    # (polled at 0x00FC2162), read byte at +0x1C (0x00FC23FE).
    done_words = (0x60C, 0x610)

    def __init__(self, busy_bit0=None, bbrx=None, rtr=None):
        if busy_bit0 not in (None, 0, 1):
            raise ValueError('SSBI busy hypothesis must be 0 or 1')
        self.busy_bit0 = busy_bit0
        self.values = {}
        self.writes = self.busy_reads = 0
        # Channel routing inferred from adie_bbrx_read_byte (SBI device 2) reaching channel 2
        # and rtr6285_* (SBI device 3) reaching channel 1.
        self.slaves = {n: slave for n, slave in ((1, rtr), (2, bbrx)) if slave is not None}
        self.rtr = rtr
        self.bbrx = bbrx
        self.armed = set()
        self.done_channel = None
        self.read_data = None
        self.commands = self.status_reads = self.data_reads = 0

    def owns(self, offset):
        if offset in (0x600, 0x604, 0x614) + self.done_words:
            return True
        rel = offset - 0x580
        return 0 <= rel < 3 * 0x28 and rel % 0x28 in tuple(self.constants) + self.shadow_fields + (0x10, 0x1C, 0x20)

    def read(self, offset, size, busy_poll=False):
        if size == 4 and offset == 0x614 and self.done_channel is not None:
            self.status_reads += 1
            mask, self.done_channel = 1 << (self.done_channel + 2), None
            return mask  # representative: only the finished channel's bit
        rel = (offset - 0x580) % 0x28
        if size == 4 and rel == 0x1C and offset < 0x600 and self.read_data is not None:
            self.data_reads += 1
            value, self.read_data = self.read_data, None
            return value
        if not busy_poll or size != 4 or rel != 0x20 or self.busy_bit0 is None:
            raise UnsupportedRegister(f'Unknown aux SSBI channel read {offset:#x}/{size}')
        self.busy_reads += 1
        return self.busy_bit0

    def command(self, n, value):
        target = self.slaves.get(n)
        ctl = self.values.get(0x580 + n * 0x28 + 8)
        if (target is None or ctl is None or self.armed != {n} or self.done_channel is not None
                or value & ~0x01FF00FF or (value & 0x01000000 and value & 0xFF)):
            raise UnsupportedRegister(f'Unsupported aux SBI command channel {n}={value:#x}')
        slave, address = (ctl >> 8) & 0x3F, (value >> 16) & 0xFF
        if value & 0x01000000:
            self.read_data = target.read(slave, address)
        else:
            target.write(slave, address, value & 0xFF)
            self.read_data = None
        self.armed = set()
        self.done_channel = n
        self.commands += 1

    def write(self, offset, size, value):
        rel = (offset - 0x580) % 0x28
        if size != 4 or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister(f'Unknown aux SSBI channel write {offset:#x}/{size}')
        if offset in self.done_words and self.slaves and value in (4, 8, 0x10):
            n = value.bit_length() - 3
            if offset == 0x610:
                self.armed = {n}
            elif self.armed != {n}:
                raise UnsupportedRegister(f'Unexpected aux SSBI word order {offset:#x}={value:#x}')
            self.values[offset] = value
            self.writes += 1
            return
        if rel == 0x10 and offset < 0x600:
            self.writes += 1
            return self.command((offset - 0x580) // 0x28, value)
        if offset in self.done_words or offset == 0x614 or rel in (0x1C, 0x20):
            raise UnsupportedRegister(f'Unknown aux SSBI channel write {offset:#x}={value:#x}')
        if offset == 0x600:
            ok = value == 0
        elif offset == 0x604 or rel in self.shadow_fields:
            ok = True
        else:
            ok = value in self.constants[rel]
        if not ok:
            raise UnsupportedRegister(f'Unexpected aux SSBI channel value {offset:#x}={value:#x}')
        self.values[offset] = value
        self.writes += 1

    def state(self):
        return dict(registers=self.values, writes=self.writes, readback_modeled=False,
                    busy_bit0_hypothesis=self.busy_bit0, busy_reads=self.busy_reads,
                    commands=self.commands, status_reads=self.status_reads, data_reads=self.data_reads,
                    bbrx=self.bbrx.state() if self.bbrx else None, channel_routing={2: 'BBRX'},
                    transfers_complete_immediately=self.bbrx is not None, irq_delivery_modeled=False)


class SleepControllers:
    """Two sleep controllers at 0x90005200 + n*0x44 (sleepctl_*), seen from the ARM side.

    +0x24 status is an explicit seed; writes to +0x0C/+0x14 are acknowledged at once in
    bit 0 of +0x10/+0x18 (the guest waits for that sync bit). Timers, sleep entry and
    interrupts are not modeled.
    """
    BASE, STRIDE, COUNT = 0x200, 0x44, 2
    STATUS = 0x24
    ACKED = {0x0C: 0x10, 0x14: 0x18}
    PLAIN_WRITES = (0x08,)

    def __init__(self, status):
        if not 0 <= status <= 0xFFFFFFFF:
            raise ValueError('sleep controller status seed must fit 32 bits')
        self.status = status
        self.values = [{} for _ in range(self.COUNT)]
        self.acked = [set() for _ in range(self.COUNT)]
        self.reads = self.writes = 0
        self.history = []

    def split(self, offset):
        rel = offset - self.BASE
        if not 0 <= rel < self.STRIDE * self.COUNT:
            return None
        return rel // self.STRIDE, rel % self.STRIDE

    def owns(self, offset):
        return self.split(offset) is not None

    def read(self, offset, size):
        n, field = self.split(offset)
        if size == 4 and field == self.STATUS:
            self.reads += 1
            return self.status
        if size == 4 and field in self.ACKED.values():
            source = next(k for k, v in self.ACKED.items() if v == field)
            if source in self.acked[n]:
                self.reads += 1
                return 1
        if size == 4 and field in self.values[n] and field not in self.ACKED.values():
            self.reads += 1
            return self.values[n][field]
        raise UnsupportedRegister(f'Unknown sleep controller {n} read +{field:#x}')

    def write(self, offset, size, value):
        n, field = self.split(offset)
        if size != 4 or not 0 <= value <= 0xFFFFFFFF or field not in tuple(self.ACKED) + self.PLAIN_WRITES:
            raise UnsupportedRegister(f'Unknown sleep controller {n} write +{field:#x}={value:#x}')
        self.values[n][field] = value
        if field in self.ACKED:
            self.acked[n].add(field)
        self.writes += 1
        if len(self.history) < 64:
            self.history.append(dict(controller=n, field=field, value=value))

    def state(self):
        return dict(status_hypothesis=self.status, registers=self.values, reads=self.reads,
                    writes=self.writes, history=self.history, write_sync_immediate_assumed=True,
                    sleep_timers_modeled=False, interrupts_modeled=False)


class AuxiliaryClockInit:
    """Observed init sequence and explicitly programmed clock parameter words."""
    base = 0x90005000
    size = 0x1000
    parameter_offsets = (0x10, 0x14, 0x18, 0x1C, 0x20, 0x24,
                         0x28, 0x2C, 0x30, 0x34, 0x38, 0x3C, 0x40, 0x44,
                         0x48, 0x4C, 0x50, 0x54, 0x58, 0x5C, 0x60, 0x64, 0x68,
                         0x8C, 0x90, 0x94, 0xAC, 0xB0, 0xBC, 0x838)
    control94_mask = 0x3FF3FFFF
    control90_mask = 0x0018FFFF
    control04_mask = 0x3
    # Write-only constant stores in clk_regime_init; no guest read observed.
    constant_writes = {0x81C: (1,), 0x504: (1,)}

    # 0x9000509C bit 14: rflib_msm_mdsp_clocks_running (0x0220EA38) returns 1 when it is clear.
    MDSP_CLOCK_STATUS, MDSP_CLOCK_OFF_BIT = 0x9C, 0x4000

    def __init__(self, control94_bits=None, control90_bits=None, control04_bits=None, dmov_clock_bits=None, hw_misc_word=None, ssbi_busy_bit0=None, bbrx=None, mdsp_clocks_off=None, pdm_writes=False, rtr=None, sleepctl_status=None):
        self.sleepctl = SleepControllers(sleepctl_status) if sleepctl_status is not None else None
        self.pdm_writes = pdm_writes
        self.pdm_values = {}
        if mdsp_clocks_off not in (None, 0, 1):
            raise ValueError('MDSP clocks-off hypothesis must be 0 or 1')
        self.mdsp_clocks_off = mdsp_clocks_off
        self.mdsp_clock_status_reads = 0
        if control94_bits is not None and (control94_bits < 0 or control94_bits & ~self.control94_mask):
            raise ValueError('Auxiliary clock 0x94 bits must fit mask 0x3FF3FFFF')
        if control90_bits is not None and (control90_bits < 0 or control90_bits & ~self.control90_mask):
            raise ValueError('Auxiliary clock 0x90 bits must fit mask 0x0018FFFF')
        if control04_bits is not None and (control04_bits < 0 or control04_bits & ~self.control04_mask):
            raise ValueError('Auxiliary clock 0x04 bits must fit mask 0x3')
        if dmov_clock_bits is not None and (dmov_clock_bits < 0 or dmov_clock_bits & ~0x3FC):
            raise ValueError("DMOV clock bits must fit mask 0x3FC")
        self.dmov_clock_bits = dmov_clock_bits
        self.hw_misc = HwMiscControl(hw_misc_word)
        self.ssbi_channels = AuxSSBIChannels(ssbi_busy_bit0, bbrx, rtr)
        self.reads = self.writes = 0
        self.value = None
        self.initial_read = self.initial_written = False
        self.clear_read = self.clear_written = False
        self.control94_bits = control94_bits
        self.control90_bits = control90_bits
        self.control04_bits = control04_bits
        self.control04 = control04_bits
        self.control04_writes = []
        self.constants = {}
        self.parameters = {} if control94_bits is None else {0x94: control94_bits}
        if control90_bits is not None:
            self.parameters[0x90] = control90_bits
        if dmov_clock_bits is not None:
            self.parameters[0x838] = dmov_clock_bits
        self.switch_commands = []
        self.pulse_phase = 0
        self.pulse_read_pending = False
        self.pulse_reads = self.pulse_writes = 0
        self.pulse_commands = []

    windows = ()  # extra register models (RXFELatches, SBIHwRequestEnable) checked first

    def read(self, offset, size, discarded_clear=False, discarded_pulse=False, discarded_hw_misc=False, busy_poll=False):
        for window in self.windows:
            if window.owns(self.base + offset):
                return window.read(self.base + offset, size)
        if self.sleepctl and self.sleepctl.owns(offset) and not busy_poll:
            return self.sleepctl.read(offset, size)
        if self.pdm_writes and size == 4 and offset in self.pdm_values and not (discarded_clear or discarded_pulse or discarded_hw_misc or busy_poll):
            return self.pdm_values[offset]  # last guest write (clkrgm_rm_handler_tcxo_pdm RMW of +0x86C)
        if busy_poll or self.ssbi_channels.owns(offset):
            return self.ssbi_channels.read(offset, size, busy_poll=busy_poll)
        if (offset, size) == (self.MDSP_CLOCK_STATUS, 4) and self.mdsp_clocks_off is not None:
            self.mdsp_clock_status_reads += 1
            return self.MDSP_CLOCK_OFF_BIT if self.mdsp_clocks_off else 0  # other bits unknown
        if offset in self.hw_misc.offsets or discarded_hw_misc:
            return self.hw_misc.read(offset, size, discarded=discarded_hw_misc)
        if discarded_pulse:
            if offset != 0xC or size != 4 or self.pulse_read_pending:
                raise UnsupportedRegister('Unknown discarded clock pulse read')
            self.pulse_read_pending = True
            self.pulse_reads += 1
            self.reads += 1
            return 0  # representative; original STR uses r7 or r5, not loaded r1
        if discarded_clear:
            if offset != 0 or size != 4 or not self.initial_written or self.clear_read:
                raise UnsupportedRegister('Unsupported discarded auxiliary clock clear read')
            self.clear_read = True
            self.reads += 1
            return 0  # representative only; original store uses r6, not loaded r1
        if size == 4 and offset in self.parameters and offset != 0xBC:
            self.reads += 1
            return self.parameters[offset]
        if (offset, size) == (4, 4) and self.control04 is not None:
            self.reads += 1
            return self.control04
        if offset == 0 and size == 4 and self.clear_written:
            self.reads += 1
            return self.value
        if offset != 0 or size != 4 or self.initial_read or self.initial_written:
            raise UnsupportedRegister('Unsupported auxiliary clock-init read')
        self.initial_read = True
        self.reads += 1
        return 0  # immediately discarded by original ASR, not hardware status

    def write(self, offset, size, value):
        for window in self.windows:
            if window.owns(self.base + offset):
                return window.write(self.base + offset, size, value)
        if self.sleepctl and self.sleepctl.owns(offset):
            return self.sleepctl.write(offset, size, value)
        if self.pdm_writes and size == 4 and offset in (0x868, 0x86C) and 0 <= value <= 0xFFFFFFFF:
            self.pdm_values[offset] = value  # rfagc_init_pdm second PDM pair; output not modeled
            self.writes += 1
            return
        if self.ssbi_channels.owns(offset):
            return self.ssbi_channels.write(offset, size, value)
        if offset in self.hw_misc.offsets:
            return self.hw_misc.write(offset, size, value)
        if offset == 0xC:
            expected = 1 if self.pulse_phase == 0 else 0
            if size != 4 or not self.pulse_read_pending or value != expected:
                raise UnsupportedRegister('Unknown clock pulse command')
            self.pulse_read_pending = False
            self.pulse_phase ^= 1
            self.pulse_writes += 1
            self.writes += 1
            if len(self.pulse_commands) < 64:
                self.pulse_commands.append(value)
            return
        if size == 4 and value in self.constant_writes.get(offset, ()):
            self.constants[offset] = value
            self.writes += 1
            return
        if (offset, size) == (4, 4):
            # Every observed AMSS/OEMSBL store is a read-modify-write within bits 0-1.
            if self.control04 is None or not 0 <= value <= self.control04_mask:
                raise UnsupportedRegister(f'Unsupported auxiliary clock 0x04 write {value:#x}')
            self.control04 = value
            self.writes += 1
            if len(self.control04_writes) < 64:
                self.control04_writes.append(value)
            return
        if size == 4 and offset in self.parameter_offsets and 0 <= value <= 0xFFFFFFFF:
            if offset == 0x838 and value & ~0x3FF:
                raise UnsupportedRegister("Unsupported high DMOV clock bits")
            if offset == 0x94 and value & 0xC0000000:
                raise UnsupportedRegister('Unsupported high auxiliary clock 0x94 bits')
            if offset == 0x90 and value & ~0x7FFFFF:
                raise UnsupportedRegister('Unsupported high auxiliary clock 0x90 bits')
            if offset == 0xBC:
                if value not in (0, 1):
                    raise UnsupportedRegister('Unsupported auxiliary clock switch command')
                if len(self.switch_commands) < 64:
                    self.switch_commands.append(value)
            self.parameters[offset] = value
            self.writes += 1
            return
        if offset == 0 and size == 4 and value == 0 and self.clear_read and not self.clear_written:
            self.clear_written = True
            self.value = value
            self.writes += 1
            return
        if offset == 0 and size == 4 and self.clear_written and 0 <= value <= 0xFFFFFFFF:
            self.value = value
            self.writes += 1
            return
        if offset != 0 or size != 4 or value != 0xFFFFFFFF or self.initial_written or not self.initial_read:
            raise UnsupportedRegister('Unsupported auxiliary clock-init write')
        self.initial_written = True
        self.value = value
        self.writes += 1

    def state(self):
        return dict(pdm_pair_writes=self.pdm_values if self.pdm_writes else None,
                    sleep_controllers=self.sleepctl.state() if self.sleepctl else None,
                    discarded_initial_read_representative=0, reset_value_known=False,
                    discarded_clear_read_representative=0, clear_read=self.clear_read,
                    clear_written=self.clear_written,
                    control_readback_modeled=self.clear_written,
                    reads=self.reads, writes=self.writes, written_value=self.value,
                    programmed_registers=self.parameters,
                    control94_bits_hypothesis=self.control94_bits,
                    control94_preserved_mask=self.control94_mask, switch_commands=self.switch_commands,
                    control90_bits_hypothesis=self.control90_bits, control90_preserved_mask=self.control90_mask,
                    dmov_clock_bits_hypothesis=self.dmov_clock_bits, dmov_clock_preserved_mask=0x3FC,
                    control04_bits_hypothesis=self.control04_bits, control04_mask=self.control04_mask,
                    control04_value=self.control04, control04_writes=self.control04_writes,
                    reset_pulse=dict(reads=self.pulse_reads, writes=self.pulse_writes,
                                     commands=self.pulse_commands, phase=self.pulse_phase,
                                     discarded_read_representative=0, hardware_effects_modeled=False),
                    write_only_constants=self.constants, hw_misc=self.hw_misc.state(),
                    ssbi_channels=self.ssbi_channels.state(),
                    mdsp_clock_status=dict(clocks_off_hypothesis=self.mdsp_clocks_off,
                                           reads=self.mdsp_clock_status_reads, other_bits_known=False),
                    hardware_effects_modeled=False)


class DMOVBusControl:
    """Observed DMOV initialization words; no transfer engine."""
    base = 0x90400000
    size = 0x1000
    channel_constants = {**{offset: 2 for offset in range(0x280, 0x2A0, 4)},
                         **{offset: 0x8F for offset in range(0x240, 0x260, 4)}}
    ci_offsets = tuple(range(0x390, 0x3A4, 4))

    def __init__(self, preserved_bits=None, debug_bit0=None, start_status_bits=None):
        if preserved_bits is not None and (preserved_bits < 0 or preserved_bits & ~0xFFFFFC00):
            raise ValueError('DMOV bus bits must fit mask 0xFFFFFC00')
        if debug_bit0 not in (None, 0, 1):
            raise ValueError("DMOV debug bit hypothesis must be 0 or 1")
        if start_status_bits is not None and (start_status_bits < 0 or start_status_bits & ~0xF8000000):
            raise ValueError("DMOV start status bits must fit mask 0xF8000000")
        self.start_status_bits = start_status_bits
        self.start_status_reads = self.start_fifo_reads = 0
        self.start_drain_channel = None
        self.start_drain_domain = None
        self.start_drain_remaining = 0
        self.debug_bit0 = debug_bit0
        self.debug_bit0_reads = 0
        self.debug_commands = []
        self.debug_command_writes = 0
        self.channel_configuration = {}
        self.channel_configuration_reads = self.channel_configuration_writes = 0
        self.channel_configuration_history = []
        self.preserved_bits = preserved_bits
        self.value = preserved_bits
        self.reads = self.writes = 0
        self.channel_initialization = {}
        self.channel_initialization_writes = 0
        self.ci_configuration = {}
        self.ci_writes = self.ci_reads = 0
        self.ci_read_pending = None
        self.device_init_commands = []
        self.device_init_writes = 0
        self.device_init_phase = 0
        self.channel_probe_channel = None
        self.channel_probe_domain = None
        self.channel_probe_remaining = 0
        self.channel_probe_status_reads = self.channel_probe_result_reads = 0

    def read(self, offset, size, discarded_ci_read=False, discarded_channel_read=None, debug_bit0_read=False, start_status_read=False, discarded_start_fifo=False):
        if start_status_read:
            domain, word = divmod(offset, 0x400)
            if size != 4 or domain not in range(4) or word not in range(0x200, 0x220, 4) or self.start_status_bits is None:
                raise UnsupportedRegister('Unknown DMOV channel start status')
            count = (self.start_status_bits >> 29) if not self.start_status_bits & 0x18000000 else 0
            self.start_drain_remaining = count
            self.start_drain_channel = (word-0x200)//4 if count else None
            self.start_drain_domain = domain if count else None
            self.start_status_reads += 1
            self.reads += 1
            return self.start_status_bits
        if discarded_start_fifo:
            if (size != 4 or self.start_drain_channel is None or self.start_drain_remaining <= 0
                    or offset != 0x40+4*self.start_drain_channel+0x400*self.start_drain_domain):
                raise UnsupportedRegister('Unknown DMOV channel start FIFO read')
            self.start_drain_remaining -= 1
            self.start_fifo_reads += 1
            self.reads += 1
            if self.start_drain_remaining == 0:
                self.start_drain_channel = None
                self.start_drain_domain = None
            return 0
        if debug_bit0_read:
            if size != 4 or offset not in range(0x280, 0x2A0, 4) or self.debug_bit0 is None:
                raise UnsupportedRegister("Unknown DMOV debug bit zero")
            self.debug_bit0_reads += 1
            self.reads += 1
            return self.debug_bit0
        if discarded_channel_read is not None:
            if size != 4:
                raise UnsupportedRegister('Unknown discarded DMOV channel read width')
            if discarded_channel_read == 'status':
                domain, word = divmod(offset, 0x400)
                if domain not in range(4) or word not in range(0x200, 0x220, 4) or self.channel_probe_channel is not None:
                    raise UnsupportedRegister('Unknown discarded DMOV channel status read')
                self.channel_probe_channel = (word-0x200)//4
                self.channel_probe_domain = domain
                self.channel_probe_remaining = 8
                self.channel_probe_status_reads += 1
            elif discarded_channel_read == 'result':
                if (self.channel_probe_channel is None or self.channel_probe_remaining <= 0
                        or offset != 0x40+4*self.channel_probe_channel+0x400*self.channel_probe_domain):
                    raise UnsupportedRegister('Unknown discarded DMOV result FIFO read')
                self.channel_probe_remaining -= 1
                self.channel_probe_result_reads += 1
                if self.channel_probe_remaining == 0:
                    self.channel_probe_channel = None
                    self.channel_probe_domain = None
            else:
                raise UnsupportedRegister('Unknown discarded DMOV channel read kind')
            self.reads += 1
            return 0  # values are overwritten before the next external call
        if discarded_ci_read:
            if size != 4 or offset not in self.ci_offsets or self.ci_read_pending != offset:
                raise UnsupportedRegister('Unknown discarded DMOV CI read')
            self.ci_read_pending = None
            self.ci_reads += 1
            self.reads += 1
            return 0  # immediately overwritten by MOVS r0,#1 in original code
        if size == 4 and offset in self.channel_configuration:
            self.channel_configuration_reads += 1
            self.reads += 1
            return self.channel_configuration[offset]
        if (offset, size) != (0x3D8, 4) or self.value is None:
            raise UnsupportedRegister('Unknown DMOV bus control initial value')
        self.reads += 1
        return self.value

    def write(self, offset, size, value, debug_control=False, channel_control=False):
        if channel_control:
            if size != 4 or offset not in range(0x240, 0x260, 4) or not 0 <= value <= 0xFFFFFFFF or value & ~0xFFFF08FF:
                raise UnsupportedRegister("Unknown DMOV channel configuration")
            self.channel_configuration[offset] = value
            self.channel_configuration_writes += 1
            self.writes += 1
            if len(self.channel_configuration_history) < 64:
                self.channel_configuration_history.append(dict(offset=offset, value=value))
            return
        if debug_control:
            if size != 4 or offset not in range(0x280, 0x2A0, 4) or value not in (0, 2):
                raise UnsupportedRegister("Unknown DMOV debug control command")
            self.debug_command_writes += 1
            self.writes += 1
            if len(self.debug_commands) < 64:
                self.debug_commands.append(dict(offset=offset, value=value))
            return
        if offset == 0x3D0:
            valid = value == 0xFFFFFFFF if self.device_init_phase == 0 else (value & 0x1FF) == 0
            if size != 4 or not 0 <= value <= 0xFFFFFFFF or not valid:
                raise UnsupportedRegister('Unknown DMOV device initialization command')
            self.device_init_phase ^= 1
            self.device_init_writes += 1
            self.writes += 1
            if len(self.device_init_commands) < 64:
                self.device_init_commands.append(value)
            return
        if offset in self.ci_offsets:
            valid = (value == 0 or ((value & 0xFFF0) == 0 and (value & 15) in (1,2,4,8)
                                   and ((value >> 16) & 255) <= ((value >> 24) & 255) < 255))
            if size != 4 or not 0 <= value <= 0xFFFFFFFF or not valid:
                raise UnsupportedRegister('Unknown DMOV CI configuration')
            self.ci_configuration[offset] = value
            self.ci_read_pending = offset if value else None
            self.ci_writes += 1
            self.writes += 1
            return
        expected = self.channel_constants.get(offset)
        if size == 4 and expected is not None and value == expected:
            self.channel_initialization[offset] = value
            if offset in range(0x240, 0x260, 4):
                self.channel_configuration[offset] = value
            self.channel_initialization_writes += 1
            self.writes += 1
            return
        if (offset, size) != (0x3D8, 4) or not 0 <= value <= 0xFFFFFFFF or (value & 0x3FF) != 0xC0:
            raise UnsupportedRegister('Unknown DMOV bus control write')
        self.value = value
        self.writes += 1

    def state(self):
        return dict(preserved_bits_hypothesis=self.preserved_bits, preserved_mask=0xFFFFFC00,
                    value=self.value, reads=self.reads, writes=self.writes,
                    channel_initialization=self.channel_initialization,
                    channel_initialization_writes=self.channel_initialization_writes,
                    ci_programming=dict(configuration=self.ci_configuration, writes=self.ci_writes,
                                        discarded_reads=self.ci_reads, discarded_read_representative=0,
                                        access_control_effects_modeled=False),
                    device_initialization=dict(commands=self.device_init_commands, writes=self.device_init_writes,
                                               phase=self.device_init_phase, hardware_effects_modeled=False),
                    channel_probe=dict(status_reads=self.channel_probe_status_reads,
                                       result_reads=self.channel_probe_result_reads,
                                       active_channel=self.channel_probe_channel, active_domain=self.channel_probe_domain, remaining=self.channel_probe_remaining,
                                       discarded_read_representative=0, status_value_known=False,
                                       fifo_contents_known=False,
                                       read_side_effects_modeled=False),
                    channel_configuration=dict(registers=self.channel_configuration,
                                               reads=self.channel_configuration_reads, writes=self.channel_configuration_writes,
                                               write_history=self.channel_configuration_history, readback_modeled=True),
                    channel_start_status=dict(hypothesis=self.start_status_bits, used_mask=0xF8000000,
                                              status_reads=self.start_status_reads, fifo_reads=self.start_fifo_reads,
                                              active_channel=self.start_drain_channel, active_domain=self.start_drain_domain, remaining=self.start_drain_remaining,
                                              lower_bits_known=False, hardware_status_generated=False,
                                              read_side_effects_modeled=False),
                    debug_bit0=dict(hypothesis=self.debug_bit0, reads=self.debug_bit0_reads,
                                    upper_bits_known=False, commands=self.debug_commands,
                                    command_writes=self.debug_command_writes, hardware_error_generation_modeled=False),
                    transfers_modeled=False, hardware_effects_modeled=False)


class ClockGateInit:
    """One discarded read and full write in clk_regime_config_cgc; no gate status."""
    base = 0x90004000
    size = 0x1000

    def __init__(self):
        self.reads = self.writes = 0
        self.clear_writes = 0
        self.stmr_enable_writes = 0
        self.rxf_discarded_reads = self.rxf_clear_writes = 0
        self.stmr_events = {}
        self.stmr_event_writes = 0
        self.stmr_event_history = []
        self.stmr_commands = []
        self.stmr_values = {}

    # stmr_init (0x01EDEB46) clears three STMR event words listed in the table at 0x03269818
    # (fields 0x1F000000 / 0xFF0000 / 0xFFFF); stmr_set_event_* read-modify-write them.
    # Hypothesis: written value reads back. Event timing and interrupts are not modeled.
    # stmr_set_event_firing_times (0x01EDED62): 32 firing-time words 0x8C0..0x93C from the
    # table at 0x03269940, each written as (time << 8) & 0xFF00 with time <= 0x95.
    STMR_FIELDS = {**dict.fromkeys((0x8B0, 0x8B4, 0x8B8), 0x1FFFFFFF),
                   **dict.fromkeys(range(0x8C0, 0x940, 4), 0xFF00)}
    STMR_EVENT_WORDS = tuple(STMR_FIELDS)

    # WCDMA STMR status latch: mdsp_sync_deliver_dsp_cmd (0x027ECB72) stores 1 to +0x824 and then
    # reads +0x830 (bits 0..18, kept as a timestamp). Optional running model: the latch captures
    # the chip x 8 position in the 10 ms frame (307200 per frame) from stmr_clock().
    STMR_LATCH, STMR_LATCHED_CX8 = 0x824, 0x830
    # +0x82C is read the same way (bits 0..18) by sleep_drv_stmr_status_dump; modeled as the same
    # latched cx8 position (its real counter is not established).
    STMR_LATCHED_REF = 0x82C
    # Value/command pair: l1m_send_start_agc_cmd_to_mdsp (0x01BE8D2C) stores +0x820 then +0x808 = 4,
    # as do sleep_drv_set_wall_time_modifier and drx_recover_stmr. Logged only; the running count
    # is not adjusted.
    STMR_MODIFIER, STMR_COMMAND, STMR_COMMANDS = 0x820, 0x808, (4,)
    # Live count +0x80C: l1m_send_start_agc_cmd_to_mdsp (0x01BE8E46) and drx_wake_up use the low
    # 16 bits as the chip position in the frame (window maths with 38400 chips per frame).
    # Upper bits are not used at those sites and read as 0 here.
    STMR_LIVE_CHIPS = 0x80C
    STMR_LATCH_WORDS = (STMR_LATCH, STMR_LATCHED_CX8, STMR_LATCHED_REF, STMR_MODIFIER, STMR_COMMAND, STMR_LIVE_CHIPS)
    stmr_commands = ()
    stmr_live_reads = 0
    STMR_CX8_PER_FRAME = 307200
    stmr_clock = None
    stmr_latched = None
    stmr_latches = 0

    def read_stmr_event(self, offset, size):
        if size != 4 or offset not in self.stmr_events:
            raise UnsupportedRegister(f'STMR event word {offset:#x} read before any write')
        return self.stmr_events[offset]

    def write_stmr_event(self, offset, size, value):
        if size != 4 or value & ~self.STMR_FIELDS[offset]:
            raise UnsupportedRegister(f'STMR event word {offset:#x} write {value:#x} outside table fields')
        self.stmr_events[offset] = value
        self.stmr_event_writes += 1
        if len(self.stmr_event_history) < 64:
            self.stmr_event_history.append(dict(offset=offset, value=value))

    # Optional STMR event timer (stmr_events_modeled). Lines 0/1/2 = stmr_int0/1/2_isr
    # (0x01EDEB66/7A/8E) via interrupt ids 0x13/0x14/0x15 -> PIC sources 1/2/3 (HAL descriptor
    # masks 0x2/0x4/0x8). Per line: enable word (bits 0..15, stmr_enable_events via the table at
    # 0x03269818), status read by the ISR, clear word written with the same bits by the ISR and by
    # stmr_disable_events, and the firing-time words from the tables 0x03269940/A00/A60 (lines 1
    # and 2 share 0x920..0x93C). Firing time (bits 8..15) counts 256-chip units, <= 0x95.
    STMR_EVENT_LINES = (
        dict(enable=0x8B0, status=0x890, clear=0x8A0, source=1, words=tuple(range(0x8C0, 0x900, 4))),
        dict(enable=0x8B4, status=0x894, clear=0x8A4, source=2, words=tuple(range(0x900, 0x940, 4))),
        dict(enable=0x8B8, status=0x898, clear=0x8A8, source=3, words=tuple(range(0x920, 0x940, 4))))
    STMR_EVENT_CX8_UNIT = 256 * 8
    stmr_events_modeled = False
    stmr_event_status = (0, 0, 0)
    stmr_event_fires = 0
    stmr_event_clears = 0
    stmr_event_log = ()

    def stmr_event_offsets(self):
        return {line[key] for line in self.STMR_EVENT_LINES for key in ('status', 'clear')}

    def stmr_event_step(self, previous_cx8, current_cx8):
        """Set status bits of enabled events whose firing time lies in (previous, current]."""
        status = list(self.stmr_event_status)
        for index, line in enumerate(self.STMR_EVENT_LINES):
            enabled = self.stmr_events.get(line['enable'], 0) & 0xFFFF
            for bit, word in enumerate(line['words']):
                if not enabled >> bit & 1 or word not in self.stmr_events:
                    continue
                fire = (self.stmr_events[word] >> 8 & 0xFF) * self.STMR_EVENT_CX8_UNIT
                crossed = (previous_cx8 < fire <= current_cx8 if previous_cx8 <= current_cx8
                           else fire > previous_cx8 or fire <= current_cx8)
                if crossed and not status[index] >> bit & 1:
                    status[index] |= 1 << bit
                    self.stmr_event_fires += 1
                    if len(self.stmr_event_log) < 64:
                        self.stmr_event_log = (*self.stmr_event_log, dict(line=index, event=bit, cx8=current_cx8))
        self.stmr_event_status = tuple(status)
        return self.stmr_event_status

    def read_stmr_event_status(self, offset):
        for index, line in enumerate(self.STMR_EVENT_LINES):
            if offset == line['status']:
                return self.stmr_event_status[index]
        raise UnsupportedRegister(f'STMR event status {offset:#x} not readable')

    def clear_stmr_event_status(self, offset, value):
        for index, line in enumerate(self.STMR_EVENT_LINES):
            if offset == line['clear']:
                if value & ~0xFFFF:
                    raise UnsupportedRegister(f'STMR event clear {offset:#x} = {value:#x} outside 16 events')
                status = list(self.stmr_event_status)
                status[index] &= ~value
                self.stmr_event_status = tuple(status)
                self.stmr_event_clears += 1
                return
        raise UnsupportedRegister(f'STMR event clear {offset:#x} not writable')

    windows = ()

    def owns_window(self, offset):
        return any(window.owns(self.base + offset) for window in self.windows)

    def read(self, offset, size):
        if self.stmr_events_modeled and size == 4 and offset in (0x890, 0x894, 0x898):
            return self.read_stmr_event_status(offset)
        for window in self.windows:
            if window.owns(self.base + offset):
                return window.read(self.base + offset, size)
        if self.stmr_clock is not None and (offset, size) == (self.STMR_LIVE_CHIPS, 4):
            self.stmr_live_reads += 1
            return self.stmr_clock() // 8
        if self.stmr_clock is not None and (offset, size) in ((self.STMR_LATCHED_CX8, 4), (self.STMR_LATCHED_REF, 4)):
            if self.stmr_latched is None:
                raise UnsupportedRegister('WCDMA STMR latched count read before a latch')
            return self.stmr_latched
        if offset in self.STMR_EVENT_WORDS:
            return self.read_stmr_event(offset, size)
        if (offset, size) != (0xD08, 4) or self.reads or self.writes:
            raise UnsupportedRegister('Unknown clock-gate register read')
        self.reads += 1
        return 0  # overwritten by MOVS r1,#1 before the original STR

    def read_rxf_discarded(self, offset, size):
        # clkrgm_rm_handler_rxf: LDR r2,[0xD08] is never used before the STR (0x01E3C42C/42E and,
        # on the resource-release path, 0x01E3C4D4/4D6).
        if (offset, size) != (0xD08, 4):
            raise UnsupportedRegister('Unknown clock-gate discarded read')
        self.rxf_discarded_reads += 1
        return 0  # representative; the value is discarded by the original code

    def write(self, offset, size, value):
        if self.stmr_events_modeled and size == 4 and offset in (0x8A0, 0x8A4, 0x8A8):
            return self.clear_stmr_event_status(offset, value)
        for window in self.windows:
            if window.owns(self.base + offset):
                return window.write(self.base + offset, size, value)
        if self.stmr_clock is not None and size == 4 and (
                offset == self.STMR_MODIFIER or offset == self.STMR_COMMAND and value in self.STMR_COMMANDS):
            self.stmr_values[offset] = value
            if len(self.stmr_commands) < 64:
                self.stmr_commands.append(dict(offset=offset, value=value))
            return
        if self.stmr_clock is not None and (offset, size, value) == (self.STMR_LATCH, 4, 1):
            cx8 = self.stmr_clock()
            if not 0 <= cx8 < self.STMR_CX8_PER_FRAME:
                raise UnsupportedRegister(f'WCDMA STMR cx8 position {cx8} out of range')
            self.stmr_latched = cx8
            self.stmr_latches += 1
            return
        if (offset, size, value) == (0xD08, 4, 0) and self.rxf_discarded_reads:
            self.rxf_clear_writes += 1  # clkrgm_rm_handler_rxf full store of 0
            return
        if (offset, size, value) == (0x970, 4, 0):
            self.clear_writes += 1
            return
        if offset in self.STMR_EVENT_WORDS:
            self.write_stmr_event(offset, size, value)
            return
        if (offset, size, value) == (0x970, 4, 1):
            # clkrgm_rm_handler_wcdma_stmr enable store (0x01E3C91E); write-only, no status.
            self.stmr_enable_writes += 1
            return
        if (offset, size, value) != (0xD08, 4, 1) or not self.reads or self.writes:
            raise UnsupportedRegister('Unknown clock-gate register write')
        self.writes += 1

    def state(self):
        return dict(reads=self.reads, writes=self.writes,
                    clear_writes=self.clear_writes, wcdma_stmr_enable_writes=self.stmr_enable_writes,
                    stmr_event_words={hex(k): v for k, v in self.stmr_events.items()},
                    stmr_event_writes=self.stmr_event_writes, stmr_event_history=self.stmr_event_history,
                    stmr_events_modeled=self.stmr_events_modeled, stmr_event_status=list(self.stmr_event_status), stmr_event_fires=self.stmr_event_fires, stmr_event_clears=self.stmr_event_clears, stmr_event_log=list(self.stmr_event_log), stmr_running_modeled=self.stmr_clock is not None,
                    stmr_latches=self.stmr_latches, stmr_live_chip_reads=self.stmr_live_reads, stmr_command_writes=list(self.stmr_commands), stmr_last_latched_cx8=self.stmr_latched,
                    rxf_discarded_reads=self.rxf_discarded_reads, rxf_clear_writes=self.rxf_clear_writes,
                    discarded_initial_read_representative=0,
                    written_value=1 if self.writes else None,
                    reset_value_known=False, gate_effects_modeled=False)


class RXFELatches:
    """RX front-end configuration words written by rfgtow_init / rflib_msm_set_rxfe_* (GSM init).

    Values come from the firmware's RF tables (two RX chains at 0x90000400 and 0x90000600,
    AGC words at 0x90001438.., one word at 0x90005608). They are kept as plain latches:
    a read returns the last written value, or unwritten_value before any write
    (rflib_msm_set_rxfe_bsp read-modify-writes 0x90000404, bits 0xC1F). No effects.
    """
    # rf_init_wcdma adds AGC words 0x90001418..424 and PA rotator words 0x90002954/958
    # (rfi_write_pa_tx_rot_items, NV-derived).
    WINDOWS = ((0x90000400, 0x900004E4), (0x90000600, 0x900006E4), (0x90001438, 0x90001470),
               (0x90005608, 0x9000560C), (0x90001418, 0x90001428), (0x90002954, 0x9000295C))
    EXCLUDED = (0x90000494, 0x900004A4, 0x90000694, 0x900006A4)  # CGC words modeled elsewhere

    def __init__(self, unwritten_value, windows=None, excluded=None):
        if not 0 <= unwritten_value <= 0xFFFFFFFF:
            raise ValueError('RXFE unwritten value must fit 32 bits')
        if windows is not None:
            self.WINDOWS = tuple(windows)
        if excluded is not None:
            self.EXCLUDED = tuple(excluded)
        self.unwritten_value = unwritten_value
        self.values = {}
        self.writes = 0
        self.unwritten_reads = {}

    def owns(self, address):
        return address not in self.EXCLUDED and any(lo <= address < hi for lo, hi in self.WINDOWS)

    def read(self, address, size):
        if size != 4:
            raise UnsupportedRegister(f'RXFE read {address:#x}/{size}')
        if address not in self.values:
            self.unwritten_reads[address] = self.unwritten_reads.get(address, 0) + 1
            return self.unwritten_value
        return self.values[address]

    def write(self, address, size, value):
        if size != 4:
            raise UnsupportedRegister(f'RXFE write {address:#x}/{size}')
        self.values[address] = value
        self.writes += 1

    def state(self):
        return dict(unwritten_value_hypothesis=self.unwritten_value, writes=self.writes,
                    words={f'{a:#010x}': f'{v:#x}' for a, v in sorted(self.values.items())},
                    unwritten_reads={f'{a:#010x}': n for a, n in sorted(self.unwritten_reads.items())},
                    effects_modeled=False)


class ReadOnlyWord:
    """One explicitly given read-only word; writes are unsupported."""

    def __init__(self, address, value):
        self.address, self.value = address, value
        self.reads = 0

    def owns(self, address):
        return address == self.address

    def read(self, address, size):
        if size != 4:
            raise UnsupportedRegister(f'{self.address:#x} read size {size}')
        self.reads += 1
        return self.value

    def write(self, address, size, value):
        raise UnsupportedRegister(f'Write {value:#x} to read-only word {self.address:#x}')

    def state(self):
        return dict(address=self.address, value=self.value, reads=self.reads)


class SBIHwRequestEnable:
    """HAL_sbi_HwRequestEnable (0x01923006): per SBI controller n (0x40 apart) it stores a RAM
    shadow word to 0x90005500+0x40n+0xC and 0x80004600+0x40n+4; it never reads them back.
    Only n = 0, 1 are accepted (n >= 2 would overlap the SSBI channel words at 0x90005580).
    """
    ADDRESSES = (0x9000550C, 0x9000554C, 0x80004604, 0x80004644)

    def __init__(self):
        self.values = {}
        self.writes = 0
        self.history = []

    def owns(self, address):
        return address in self.ADDRESSES

    def read(self, address, size):
        raise UnsupportedRegister(f'SBI HW request enable {address:#x} is write-only here')

    def write(self, address, size, value):
        if size != 4:
            raise UnsupportedRegister(f'SBI HW request enable write {address:#x}/{size}')
        self.values[address] = value
        self.writes += 1
        if len(self.history) < 64:
            self.history.append(dict(address=f'{address:#010x}', value=f'{value:#x}'))

    def state(self):
        return dict(writes=self.writes, history=self.history, readback_modeled=False,
                    request_effects_modeled=False)


# WCDMA downlink init (dl_init, eq_init, stmr ISRs) words found by a scout run that let every
# access through; used with RXFELatches(..., WCDMA_DL_WINDOWS). 0x9000103C/1040 are CGC words
# modeled elsewhere and stay outside.
WCDMA_DL_WINDOWS = ((0x9000100C, 0x9000103C), (0x90001048, 0x9000104C), (0x90001050, 0x90001054),
                    (0x9000192C, 0x90001930), (0x90002924, 0x90002954), (0x9000295C, 0x90002960),
                    (0x900030B4, 0x900030C0), (0x90004894, 0x90004898), (0x900048A4, 0x900048A8),
                    (0x90004970, 0x90004974), (0x90004D00, 0x90004D30))


class ClockCGCRegisters:
    """Finite CGC words observed in AMSS; initial state is an explicit hypothesis."""
    size = 0x1000
    preserved = {0x90000000: (0x494, 0x4A4, 0x694, 0x6A4),
                 0x90002000: (0x42C, 0x430, 0x52C, 0x530)}
    full_writes = {0x90001000: (0x03C, 0x040, 0x910, 0x918, 0x900, 0x904, 0x870),
                   0x90002000: (0x008, 0x00C),
                   0x90003000: (0x0A8, 0x0AC), 0x90006000: (0x030, 0x01C, 0x004)}

    # Full-store constants seen per word of bank 0x90001000: clock init (0 / 2) and the
    # clkrgm_rm_handler_wcdma_demod enable path (0x01E3C532..0x01E3C544).
    observed_1000_values = {0x03C: (0, 0x1FF), 0x040: (2, 0x3F), 0x910: (0, 0x3FFFFF), 0x918: (0, 0x3FFFFF),
                            # wl1_enable_clocks (0x01E7F8A2..0x01E7F8AE): constant stores, meaning unknown
                            0x904: (0,), 0x900: (0,), 0x870: (0x20,)}

    # rfagc_init_pdm (0x0123A0B4): PDM block 0x90001400 and a second pair at 0x90005868.
    PDM_CONTROL = 0x400
    pdm_full_writes = {0x90001000: (0x428, 0x42C, 0x434)}  # 0x90005868/586C: AuxiliaryClockInit

    # RX front end 0x90001400 (virtual 0xFB801400): constant stores of
    # rflib_msm_init_lna_and_mixer_range (0x0220E8A2), rfagc_init_lna_ctl (0x0123A2B4) and
    # rfagc_init_agc_ctl_for_gtow (0x0123B53C, +0x40C = 1); rflib_msm_enable_lna_and_mixer_range
    # (0x0220E8C2) stores +0x404 = 0x50A12.
    LNA_WRITES = {0x404: (0x3060, 0x50A12), 0x408: (0x24,), 0x40C: (1, 0x1001), 0x410: (0x1001,), 0x414: (0x1001,), 0x474: (0x1001,)}
    # LDR whose result is overwritten before use (inside INTLOCK, before the STR of 0x1001).
    LNA_DISCARDED_READS = {0x0220E8B2: 0x474, 0x0123A2C6: 0x410, 0x0123A2D8: 0x414}

    def __init__(self, base, initial_word=None, pdm_control_word=None, lna_writes=False):
        if base not in self.preserved and base not in self.full_writes:
            raise ValueError('Unknown CGC bank')
        if lna_writes and base != 0x90001000:
            raise ValueError('RX LNA writes live in CGC bank 0x90001000')
        self.lna = lna_writes
        self.lna_history = []
        self.lna_discarded_reads = 0
        if pdm_control_word is not None and not 0 <= pdm_control_word <= 0xFFFFFFFF:
            raise ValueError('PDM control seed must fit 32 bits')
        self.pdm = pdm_control_word is not None
        self.pdm_history = []
        if initial_word is not None and not 0 <= initial_word <= 0xFFFFFFFF:
            raise ValueError('CGC initial word must fit 32 bits')
        self.base = base
        self.initial_word = initial_word
        self.values = {} if initial_word is None else dict.fromkeys(self.preserved.get(base, ()), initial_word)
        self.reads = self.writes = 0
        self.gstmr_count = None
        self.gstmr_count_reads = 0
        if self.pdm and base == 0x90001000:
            self.values[self.PDM_CONTROL] = pdm_control_word

    # GSTMR status word +0 of bank 0x90006000: gstmr_rd_qsymbol_count (0x005858CA) takes
    # bits 4..17 (quarter symbols, 5000 per frame), gstmr_rd_symbol_count bits 6..17 mod
    # 1250, gstmr_rd_odd_even bit 18. No other bits are read.
    GSTMR_STATUS, GSTMR_BITS, GSTMR_QSYMBOLS = 0x000, 0x7FFF0, 5000

    def set_gstmr_count(self, word):
        if self.base != 0x90006000:
            raise ValueError('GSTMR lives in CGC bank 0x90006000')
        if word & ~self.GSTMR_BITS or (word >> 4) & 0x3FFF >= self.GSTMR_QSYMBOLS:
            raise ValueError('GSTMR count word: bits 4..18 only, quarter symbols below 5000')
        self.gstmr_count = word

    def set_gstmr_running(self, clock):
        """clock() -> (quarter symbols into the frame, frame number); the status word follows it."""
        if self.base != 0x90006000 or self.gstmr_count is not None:
            raise ValueError('GSTMR runs in bank 0x90006000 and excludes a constant count word')
        self.gstmr_clock = clock
        self.gstmr_delays = []

    gstmr_clock = None
    gstmr_delays = ()

    windows = ()  # extra register models (RXFELatches, SBIHwRequestEnable) checked first

    def read(self, offset, size):
        for window in self.windows:
            if window.owns(self.base + offset):
                return window.read(self.base + offset, size)
        if (size, offset) == (4, self.GSTMR_STATUS) and self.gstmr_clock is not None:
            self.gstmr_count_reads += 1
            qsymbols, frame = self.gstmr_clock()
            if not 0 <= qsymbols < self.GSTMR_QSYMBOLS:
                raise UnsupportedRegister(f'GSTMR quarter-symbol count {qsymbols} out of range')
            return qsymbols << 4 | (frame & 1) << 18
        if (size, offset) == (4, self.GSTMR_STATUS) and self.gstmr_count is not None:
            self.gstmr_count_reads += 1
            return self.gstmr_count
        if size != 4 or offset not in self.values:
            raise UnsupportedRegister(f'Unknown CGC word {self.base+offset:#x}/{size}')
        self.reads += 1
        return self.values[offset]

    def read_lna_discarded(self, offset, size, pc):
        if not self.lna or size != 4 or self.LNA_DISCARDED_READS.get(pc) != offset:
            raise UnsupportedRegister(f'Unknown RX LNA read {self.base+offset:#x}/{size}')
        self.lna_discarded_reads += 1
        return 0  # representative; the original code overwrites the register value

    def write(self, offset, size, value):
        for window in self.windows:
            if window.owns(self.base + offset):
                return window.write(self.base + offset, size, value)
        # rfi_override_pa_range_val (0x005AED0C) read-modify-writes 0x404: (old & 0xFFFE3), plus 0xC
        # when the PA range override is on.
        pa_range = (offset == 0x404 and offset in self.values
                    and value in (self.values[offset] & 0xFFFE3, (self.values[offset] & 0xFFFE3) | 0xC))
        if self.lna and size == 4 and (value in self.LNA_WRITES.get(offset, ()) or pa_range):
            self.values[offset] = value
            self.writes += 1
            if len(self.lna_history) < 64:
                self.lna_history.append(dict(offset=offset, value=value))
            return
        if self.pdm and size == 4 and 0 <= value <= 0xFFFFFFFF and (
                offset in self.pdm_full_writes.get(self.base, ())
                or self.base == 0x90001000 and offset == self.PDM_CONTROL
                and (value & ~self.values[offset] == 0  # observed: AND-mask only, no bit set
                     # rfagc_enable_rx_agc (0x0123AB0A): (old & 0x6D) + 0x300, RX AGC enable bits 8..9
                     or value == (self.values[offset] & 0x6D) | 0x300)):
            if len(self.pdm_history) < 64:
                self.pdm_history.append(dict(offset=offset, value=value))
            self.values[offset] = value
            self.writes += 1
            return
        allowed = self.preserved.get(self.base, ()) + self.full_writes.get(self.base, ())
        if size != 4 or offset not in allowed or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister(f'Unknown CGC write {self.base+offset:#x}/{size}')
        if self.base == 0x90003000 and value != 0:
            raise UnsupportedRegister('Only observed CGC zero writes are supported')
        if (self.base == 0x90006000 and offset == 0x004 and self.gstmr_clock is not None
                and value & ~0x3FFF0 == 0x180000 and (value >> 4) & 0x3FFF < self.GSTMR_QSYMBOLS):
            # gstmr_delay_interrupt (0x00585BB2): 3 << 19 | quarter symbols << 4; the shift is
            # logged only, the modeled frame tick keeps its period.
            if len(self.gstmr_delays) < 64:
                self.gstmr_delays.append((value >> 4) & 0x3FFF)
            self.values[offset] = value
            self.writes += 1
            return
        if self.base == 0x90006000 and offset == 0x004 and value != 0x180000:
            # gstmr_init (0x00585A68): single constant store 3 << 19; timer effects not modeled.
            raise UnsupportedRegister(f'GSTMR control word {value:#x} not observed')
        if self.base == 0x90006000 and offset == 0x01C and value not in (0xF, 0):
            # gstmr_gsm_core_reset (0x00585AB4): reset pulse 0xF then 0; effects not modeled.
            raise UnsupportedRegister(f'GSM core reset word {value:#x} not observed')
        if self.base == 0x90006000 and offset == 0x030 and value & ~0xFF:
            # clkrgm_rm_handler_gsm_tx (0x01E3C676) RMWs bits 2/3 of +0x30; other GSM handlers
            # are expected in the same byte. Gate effects are not modeled.
            raise UnsupportedRegister(f'CGC 0x90006030 write {value:#x} outside the observed low byte')
        if self.base == 0x90001000 and value not in self.observed_1000_values[offset]:
            raise UnsupportedRegister('Unknown CGC full-write value')
        self.values[offset] = value
        self.writes += 1

    def state(self):
        return dict(initial_word_hypothesis=self.initial_word, registers=self.values,
                    reads=self.reads, writes=self.writes, gate_effects_modeled=False,
                    lna_writes_modeled=self.lna, lna_history=self.lna_history,
                    lna_discarded_reads=self.lna_discarded_reads, lna_effects_modeled=False,
                    gstmr_count_hypothesis=self.gstmr_count, gstmr_count_reads=self.gstmr_count_reads,
                    gstmr_running_modeled=self.gstmr_clock is not None, gstmr_delay_requests=list(self.gstmr_delays),
                    gstmr_delay_effect_modeled=False,
                    pdm_modeled=self.pdm, pdm_history=self.pdm_history, pdm_output_effects_modeled=False)


class GPIOConfigPort:
    """Observed TLMM index/config pair; no external levels or IRQ behavior."""
    def __init__(self):
        self.selected = None
        self.config = {}
        self.writes = 0

    def write(self, offset, size, value):
        if size != 4:
            raise UnsupportedRegister('GPIO config requires 32-bit writes')
        if offset == 0 and 0 <= value < 108:
            self.selected = value
        elif offset == 4 and self.selected is not None and 0 <= value <= 0x3F:
            self.config[self.selected] = value
        else:
            raise UnsupportedRegister(f'Unsupported GPIO config write {offset:#x}/{value:#x}')
        self.writes += 1

    def state(self):
        return dict(selected=self.selected, config=self.config, writes=self.writes,
                    external_levels=False, irq_delivery=False)


class GPIODriveStrength:
    """Four bits per pin, three meaningful; reset code is an explicit hypothesis."""
    def __init__(self, reset_code=None):
        if reset_code is not None and not 0 <= reset_code <= 7:
            raise ValueError('GPIO drive reset code must be 0..7')
        self.masks = {0xAAC+4*i: 0x77777777 if i < 13 else 0x7777 for i in range(14)}
        self.reset_code = reset_code
        self.values = {} if reset_code is None else {
            offset: (reset_code * 0x11111111) & mask for offset, mask in self.masks.items()}
        self.reads = self.writes = 0

    def read(self, offset, size):
        if size != 4 or offset not in self.values:
            raise UnsupportedRegister(f'Unknown GPIO drive initial value {offset:#x}/{size}')
        self.reads += 1
        return self.values[offset]

    def write(self, offset, size, value):
        if size != 4 or offset not in self.masks or value & ~self.masks[offset]:
            raise UnsupportedRegister(f'Unsupported GPIO drive write {offset:#x}/{value:#x}')
        self.values[offset] = value
        self.writes += 1

    def state(self):
        return dict(reset_code_hypothesis=self.reset_code, registers=self.values,
                    reads=self.reads, writes=self.writes, milliamps_calibrated=False)


class SecondaryGPIORegisters:
    """Second TLMM config pair and group latches from the guest initializer."""
    base = 0x84004000
    size = 0x1000
    # Banks 2/3 of the S0189128 GPIO bank table 0x02C9A5C4: bank -> (OUT, IN, OE).
    banks = {2: (0x408, 0x440, 0x400), 3: (0x40C, 0x444, 0x404)}
    # I2C bus 5 of table 0x030F2E60 (accelerometer path): bank 2, SCL 0x2000, SDA 0x1000.
    BUS5_SCL, BUS5_SDA = 0x2000, 0x1000

    def __init__(self, input_bits=None):
        self.gpio = GPIOConfigPort()
        self.latches = {}
        self.input_bits = {b: v for b, v in (input_bits or {}).items() if b in self.banks}
        self.input_reads = 0
        self.bus5_trace = I2CTrace() if 2 in self.input_bits else None

    def write(self, offset, size, value):
        if size == 4 and offset in (0x400, 0x404, 0x408, 0x40C):
            self.latches[offset] = value
            if self.bus5_trace and offset in (0x400, 0x408) and {0x400, 0x408} <= self.latches.keys():
                levels = self.pin_levels(2)
                self.bus5_trace.observe(levels & self.BUS5_SCL, levels & self.BUS5_SDA)
            return
        if offset not in (0x430, 0x434):
            raise UnsupportedRegister(f'Unknown secondary GPIO write {offset:#x}')
        self.gpio.write(offset-0x430, size, value)

    def pin_levels(self, bank):
        out, _, oe = self.banks[bank]
        enable = self.latches[oe]
        return (self.latches[out] & enable) | (self.input_bits[bank] & ~enable & 0xFFFFFFFF)

    def read(self, offset, size):
        if size == 4 and offset in self.latches:
            return self.latches[offset]
        for bank, (out, inp, oe) in self.banks.items():
            if size == 4 and offset == inp and bank in self.input_bits:
                if out not in self.latches or oe not in self.latches:
                    raise UnsupportedRegister(f'Secondary GPIO IN {offset:#x} before OUT/OE latches were written')
                self.input_reads += 1
                return self.pin_levels(bank)
        raise UnsupportedRegister(f'Unknown secondary GPIO read {offset:#x}/{size}')

    def state(self):
        result = dict(**self.gpio.state(), register_latches=self.latches)
        if self.input_bits:
            result['gpio_input'] = dict(input_bits_hypothesis=self.input_bits, reads=self.input_reads)
        if self.bus5_trace:
            result['bus5_i2c_trace'] = self.bus5_trace.state()
        return result


class PICTriggerRegisters:
    """Four primary-window trigger configuration words from the HAL descriptor table."""
    offsets = (0x460, 0x464, 0x468, 0x470)

    def __init__(self, initial_word=None, offsets=None):
        if initial_word is not None and not 0 <= initial_word <= 0xFFFFFFFF:
            raise ValueError('PIC trigger initial word must fit 32 bits')
        self.offsets = self.offsets if offsets is None else tuple(offsets)
        self.initial_word = initial_word
        self.values = {} if initial_word is None else dict.fromkeys(self.offsets, initial_word)
        self.reads = self.writes = 0
        self.history = []

    def read(self, offset, size):
        if size != 4 or offset not in self.values:
            raise UnsupportedRegister(f'Unknown PIC trigger initial word {offset:#x}/{size}')
        self.reads += 1
        return self.values[offset]

    def write(self, offset, size, value):
        if size != 4 or offset not in self.offsets or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister('Unknown PIC trigger write')
        self.values[offset] = value
        self.writes += 1
        if len(self.history) < 64:
            self.history.append(dict(offset=offset, value=value))

    def state(self):
        return dict(initial_word_hypothesis=self.initial_word, registers=self.values,
                    reads=self.reads, writes=self.writes, write_history=self.history,
                    irq_delivery_modeled=False, input_signals_modeled=False)


class PICGroupRegisters:
    """Written configuration latches and acknowledgement requests; no pending state."""
    def __init__(self, secondary=False):
        self.configuration_offsets = ((0x5F0, 0x578) if secondary else
            (0x454, 0x440, 0x450, 0x444, 0x44C, 0x448, 0x438, 0x43C, 0x458, 0x45C))
        self.ack_offsets = (0x5EC, 0x574) if secondary else (0x424, 0x410, 0x420, 0x414, 0x41C, 0x418, 0x408, 0x40C)
        self.offsets = self.configuration_offsets + self.ack_offsets
        self.values = {}
        self.acknowledgements = {}
        self.reads = self.writes = 0

    def read(self, offset, size):
        if size != 4 or offset not in self.values:
            raise UnsupportedRegister(f'Unknown PIC group read {offset:#x}/{size}')
        self.reads += 1
        return self.values[offset]

    def write(self, offset, size, value):
        if size != 4 or offset not in self.offsets or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister('Unknown PIC group write')
        if offset in self.ack_offsets:
            last, count = self.acknowledgements.get(offset, (None, 0))
            self.acknowledgements[offset] = (value, count+1)
        else:
            self.values[offset] = value
        self.writes += 1

    def state(self):
        return dict(configuration=self.values, reads=self.reads, writes=self.writes,
                    ack_requests={k: dict(last_value=v[0], writes=v[1]) for k, v in self.acknowledgements.items()},
                    pending_state_modeled=False, irq_delivery_modeled=False)


class GPIOInterruptRegisters:
    """Finite GPIO interrupt configuration words; no input or pending-state model."""
    def __init__(self, secondary=False):
        self.configuration_offsets = ((0x5D0, 0x5D4, 0x5A8, 0x5AC, 0x5BC, 0x5C0) if secondary else
            (0x5C8, 0x5CC, 0x5D8, 0x5A0, 0x5A4, 0x5B0, 0x5B4, 0x5B8, 0x5C4))
        self.command_offsets = (0x594, 0x598) if secondary else (0x58C, 0x590, 0x59C)
        self.offsets = self.configuration_offsets + self.command_offsets
        self.values = {}
        self.commands = {}
        self.reads = self.writes = 0
        self.pending = None  # status offset -> latched bits, only with enable_pending()

    # Secondary block, from the S0189128 HAL_gpioint group descriptors at [0x04632998+4]
    # (groups 2 and 3, GPIOs 39-54 and 55-66): status, clear (HAL_gpioint_Clear), enable.
    SECONDARY_GROUPS = {0x5E4: (0x594, 0x5A8), 0x5E8: (0x598, 0x5AC)}
    # Primary block, same descriptors: groups 0, 1+4 (shared words) and 5.
    PRIMARY_GROUPS = {0x5DC: (0x58C, 0x5A0), 0x5E0: (0x590, 0x5A4), 0x5EC: (0x59C, 0x5B0)}

    def pending_groups(self):
        return self.SECONDARY_GROUPS if self.command_offsets == (0x594, 0x598) else self.PRIMARY_GROUPS

    def enable_pending(self):
        groups = self.pending_groups()
        self.pending = {status: 0 for status in groups}
        self.offsets = tuple(o for o in self.offsets if o not in groups) + tuple(groups)
        self.latched = 0

    def raise_pending(self, status, bits):
        self.pending[status] |= bits
        self.latched += 1

    def irq_pending(self):
        return self.pending is not None and any(
            bits & self.values.get(enable, 0)
            for status, bits in self.pending.items()
            for _, enable in [self.pending_groups()[status]])

    def read(self, offset, size):
        if self.pending is not None and size == 4 and offset in self.pending:
            self.reads += 1
            return self.pending[offset]
        if size != 4 or offset not in self.values:
            raise UnsupportedRegister(f'Unknown GPIO interrupt read {offset:#x}/{size}')
        self.reads += 1
        return self.values[offset]

    def write(self, offset, size, value):
        if size != 4 or offset not in self.offsets or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister('Unknown GPIO interrupt write')
        if self.pending is not None and offset in self.pending:
            raise UnsupportedRegister(f'GPIO interrupt status write {offset:#x}')
        if offset in self.command_offsets:
            previous, count = self.commands.get(offset, (None, 0))
            self.commands[offset] = (value, count+1)
            if self.pending is not None:
                for status, (clear, _) in self.pending_groups().items():
                    if clear == offset:
                        self.pending[status] &= ~value
        else:
            self.values[offset] = value
        self.writes += 1

    def state(self):
        result = dict(configuration=self.values, reads=self.reads, writes=self.writes,
                      commands={k: dict(last_value=v[0], writes=v[1]) for k, v in self.commands.items()},
                      configuration_readback_modeled=True,
                      input_signals_modeled=False, pending_state_modeled=self.pending is not None,
                      irq_delivery_modeled=self.pending is not None)
        if self.pending is not None:
            result.update(pending=self.pending, latched=self.latched)
        return result


class SecondaryPICRegisters:
    """Trigger words, configuration latches and requests from HAL group descriptors."""
    base = 0x84000000
    size = 0x1000

    # Bank 6 of GPIO bank table 0x02C9A5C4 has only an IN word (OUT/OE entries are 0).
    GPIO_BANK6_IN = 0x588

    def __init__(self, initial_word=None, gpio_bank6_input=None):
        self.trigger = PICTriggerRegisters(initial_word, (0x5F4, 0x580, 0x57C))
        self.groups = PICGroupRegisters(secondary=True)
        self.gpio_interrupt = GPIOInterruptRegisters(secondary=True)
        self.gpio_bank6_input = gpio_bank6_input
        self.gpio_bank6_reads = 0

    def bank6_value(self):
        """Bank 6 IN with the optional side-key matrix model: a pressed key pulls its row bit low
        while its column (secondary GPIO bank 2 bit) is an output (OE 0x400) driving 0 (OUT 0x408)."""
        value = self.gpio_bank6_input
        key = self.__dict__.get('key_down')
        latches = self.__dict__.get('column_latches')
        if key is not None and latches is not None:
            row, column = key
            if latches.get(0x400, 0) & column and not latches.get(0x408, 0xFFFFFFFF) & column:
                value &= ~row
        return value

    def read(self, offset, size):
        if offset == self.GPIO_BANK6_IN and size == 4 and self.gpio_bank6_input is not None:
            self.gpio_bank6_reads += 1
            return self.bank6_value()
        if offset in self.gpio_interrupt.offsets:
            return self.gpio_interrupt.read(offset, size)
        if offset in self.groups.offsets:
            return self.groups.read(offset, size)
        return self.trigger.read(offset, size)

    def write(self, offset, size, value):
        if offset in self.gpio_interrupt.offsets:
            return self.gpio_interrupt.write(offset, size, value)
        if offset in self.groups.offsets:
            return self.groups.write(offset, size, value)
        self.trigger.write(offset, size, value)

    def state(self):
        result = dict(**self.trigger.state(), groups=self.groups.state(), gpio_interrupt=self.gpio_interrupt.state())
        if self.gpio_bank6_input is not None:
            result['gpio_bank6'] = dict(input_bits_hypothesis=self.gpio_bank6_input, reads=self.gpio_bank6_reads)
        return result


class PICControlRegister:
    """Observed HAL_pic control word; does not deliver interrupts."""
    def __init__(self, initial_bits=None):
        if initial_bits is not None and (initial_bits < 0 or initial_bits & ~6):
            raise ValueError('PIC initial bits must fit mask 0x6')
        self.initial_bits = initial_bits
        self.value = initial_bits
        self.reads = self.writes = 0
        self.history = []

    def read(self, size):
        if size != 4 or self.value is None:
            raise UnsupportedRegister('Unknown PIC control initial value')
        self.reads += 1
        return self.value

    def write(self, size, value):
        if size != 4 or not 0 <= value <= 7:
            raise UnsupportedRegister('Unknown PIC control write')
        self.value = value
        self.writes += 1
        if len(self.history) < 64:
            self.history.append(value)

    def state(self):
        return dict(initial_bits_hypothesis=self.initial_bits, initial_preserved_mask=6,
                    value=self.value, reads=self.reads, writes=self.writes,
                    write_history=self.history, irq_delivery_modeled=False)


class NANDStatus:
    """Group-3 second-level PIC status bits used by the NAND driver (0x80000488, clear via 0x80000414).

    flash_nand_ctlr_a_clear_op_status_bit writes 2 to 0x414 and fails if bit 1 of 0x488 stays set;
    write/erase completion bit 0 is cleared similarly. Command waits test bit 1;
    flash_nand_ctlr_a_wait_for_wr_er_complete (0x21A464) waits for bit 0 and clears both.
    With the model enabled no event is pending at start (explicit assumption); bits are cleared by
    writing ones to 0x414. NANDController raises the modeled completion flags.
    """
    STATUS, CLEAR = 0x488, 0x414
    MASK = 0x7

    def __init__(self):
        self.pending = 0
        self.reads = 0
        self.clears = []

    def read(self, size):
        if size != 4:
            raise UnsupportedRegister(f'Unsupported NAND status read size {size}')
        self.reads += 1
        return self.pending

    def clear(self, value):
        # HAL_pic init clears whole groups with 0xFFFFFFFF; only bits 0..2 are tracked.
        self.pending &= ~value
        if len(self.clears) < 64:
            self.clears.append(value)

    def state(self):
        return dict(pending=self.pending, reads=self.reads, first_clears=self.clears,
                    initially_idle_assumed=True, bits_known=self.MASK)


class NANDController:
    """Qualcomm NAND controller words at physical 0x60000000 (guest virtual 0xF9C00000).

    The driver (flash_nand_ctlr_a_*) uses +0x300.. registers: +0x304 takes command codes
    (0, 7 reset, 5, 6 observed in flash_nand_ctlr_a_device_probe), +0x320 holds the ID result,
    +0x31C/+0x328/+0x330 are configuration words read before being rewritten. Initial values are
    explicit per-offset hypotheses; writes read back. A non-zero command completes immediately and
    raises group-3 status bit 1 (assumption). Optional sparse image provides data/OOB reads;
    Sparse images also support sector programming and block erase; ECC is not modeled.
    """
    base = 0x60000000
    size = 0x1000
    ADDR, CMD, STATUS, DATA = 0x300, 0x304, 0x308, 0x324
    CMD_READ_WORD = 2  # flash_nand_ctlr_a_read_spare_bytes: address +0x300, status bit 3, data +0x324
    CMD_READ_SECTOR = 1  # flash_nand_ctlr_a_is_page_erased: 512 data + 16 spare bytes at +0x000..+0x20F
    CMD_PROGRAM_SECTOR = 3  # flash_nand_ctlr_a_write_page, 0x21B3F2
    CMD_ERASE_BLOCK = 4  # flash_nand_ctlr_a_erase_block, 0x21B846
    BUFFER_SIZE = 0x210

    def __init__(self, status, initial=None, erased=False, image=None):
        if erased and image is not None:
            raise ValueError('Choose an erased NAND or a sparse image')
        initial = dict(initial or {})
        for offset, value in initial.items():
            if offset % 4 or not 0x300 <= offset < 0x400 or not 0 <= value <= 0xFFFFFFFF:
                raise ValueError('NAND register hypotheses must be word offset 0x300..0x3FC = 32-bit value')
        if self.CMD in initial:
            raise ValueError('NAND command register has no initial hypothesis')
        self.status = status
        self.hypotheses = initial
        self.values = dict(initial)
        self.commands = []
        self.command_count = 0
        # Explicit hypothesis: every page and spare word is erased (0xFFFF on the x16 bus).
        self.erased = erased
        self.image = image
        self.sector_cursor = 0
        self.word_reads = []
        self.word_read_count = 0
        self.buffer = None  # filled only by a modeled sector read
        self.sector_reads = []
        self.sector_read_count = 0
        self.write_buffer = None
        self.write_coverage = set()
        self.program_count = 0
        self.erase_count = 0
        self.first_programs = []
        self.first_erases = []

    def read(self, offset, size):
        if offset < self.BUFFER_SIZE:
            if self.buffer is None or size not in (1, 2, 4) or offset % size or offset+size > self.BUFFER_SIZE:
                raise UnsupportedRegister(f'NAND buffer read {offset:#x}/{size} without a modeled sector read')
            return int.from_bytes(self.buffer[offset:offset+size], 'little')
        if size != 4 or offset not in self.values:
            raise UnsupportedRegister(f'Unknown NAND controller read {offset:#x}/{size}; use --nand-reg')
        return self.values[offset]

    def write(self, offset, size, value):
        if self.image is not None and 0 <= offset < self.BUFFER_SIZE:
            if size not in (1, 2, 4) or offset % size or offset+size > self.BUFFER_SIZE:
                raise UnsupportedRegister(f'Unsupported NAND buffer write {offset:#x}/{size}')
            if self.write_buffer is None:
                self.write_buffer = bytearray(b'\xff' * self.BUFFER_SIZE)
            self.write_buffer[offset:offset+size] = value.to_bytes(size, 'little')
            self.write_coverage.update(range(offset, offset+size))
            self.buffer = bytes(self.write_buffer)
            return
        if size != 4 or offset % 4 or not 0x300 <= offset < 0x400:
            raise UnsupportedRegister(f'Unknown NAND controller write {offset:#x}/{size}')
        if offset == self.CMD:
            self.command_count += 1
            if len(self.commands) < 256:
                self.commands.append(value)
            if self.image is not None and value not in (0, 1, 2, 3, 4, 5, 6, 7):
                raise UnsupportedRegister(f'Unmodeled NAND image command {value:#x}')
            if self.image is not None and value in (self.CMD_PROGRAM_SECTOR, self.CMD_ERASE_BLOCK):
                if self.ADDR not in self.values:
                    raise UnsupportedRegister('NAND mutation before an address was written')
                address = self.values[self.ADDR]
                try:
                    if value == self.CMD_ERASE_BLOCK:
                        if address % (64 << 9):
                            raise ValueError('NAND erase address must start a block')
                        self.image.erase_block(address >> 15)
                        self.erase_count += 1
                        if len(self.first_erases) < 64:
                            self.first_erases.append(address >> 15)
                    else:
                        if address & 0x1FF or not set(range(512)) <= self.write_coverage:
                            raise ValueError('NAND program requires zero column and 512 initialized data bytes')
                        self.image.program_sector(address >> 9, self.sector_cursor, self.write_buffer)
                        self.program_count += 1
                        if len(self.first_programs) < 64:
                            self.first_programs.append(dict(page=address >> 9, sector=self.sector_cursor,
                                                           spare_bytes_written=len(self.write_coverage-set(range(512)))))
                        self.sector_cursor += 1
                except ValueError as exc:
                    raise UnsupportedRegister(str(exc)) from exc
                self.write_buffer = None
                self.write_coverage.clear()
                self.values[self.STATUS] = 0
                self.status.pending |= 0x1  # Separate NAND write/erase completion.
            if self.image is not None and value == 6:
                self.values[self.STATUS] = 0  # Successful modeled operation, no ECC/error bits.
            if self.image is not None and value == 7:
                self.sector_cursor = 0
                self.write_buffer = None
                self.write_coverage.clear()
            if value == self.CMD_READ_SECTOR and (self.erased or self.image is not None):
                if self.ADDR not in self.values:
                    raise UnsupportedRegister('NAND sector read before an address was written')
                address = self.values[self.ADDR]
                if self.image is not None:
                    if address & 0x1FF:
                        raise UnsupportedRegister('NAND sector read with nonzero column')
                    try:
                        self.buffer = self.image.read_sector(address >> 9, self.sector_cursor)
                    except ValueError as exc:
                        raise UnsupportedRegister(str(exc)) from exc
                    self.sector_cursor += 1
                else:
                    self.buffer = bytes([0xFF]) * self.BUFFER_SIZE
                self.values[self.STATUS] = 0
                self.sector_read_count += 1
                if len(self.sector_reads) < 256:
                    self.sector_reads.append(self.values[self.ADDR])
            if value == self.CMD_READ_WORD and (self.erased or self.image is not None):
                if self.ADDR not in self.values:
                    raise UnsupportedRegister('NAND word read before an address was written')
                address = self.values[self.ADDR]
                try:
                    self.values[self.DATA] = (self.image.read_oob_word(address >> 9, address & 0x1FF)
                                              if self.image is not None else 0xFFFF)
                except ValueError as exc:
                    raise UnsupportedRegister(str(exc)) from exc
                self.values[self.STATUS] = 0
                self.word_read_count += 1
                if len(self.word_reads) < 256:
                    self.word_reads.append(self.values[self.ADDR])
            if value:
                self.status.pending |= 0x2
            return
        if offset == self.ADDR:
            self.sector_cursor = 0
        self.values[offset] = value

    def state(self):
        return dict(hypotheses=self.hypotheses, registers=self.values, commands=self.commands,
                    command_count=self.command_count, commands_complete_immediately=True,
                    erased_array_assumed=self.erased, word_read_count=self.word_read_count,
                    first_word_read_addresses=self.word_reads, sector_read_count=self.sector_read_count,
                    first_sector_read_addresses=self.sector_reads,
                    program_count=self.program_count, erase_count=self.erase_count,
                    first_programs=self.first_programs, first_erased_blocks=self.first_erases,
                    writes_persist_in_memory=self.image is not None, ecc_modeled=False,
                    unwritten_program_spare_assumed_erased=self.image is not None,
                    flash_array_modeled=self.erased or self.image is not None,
                    image=self.image.state() if self.image is not None else None)


class NANDSelectRegister:
    """7-bit NAND select word at 0x80000380 (guest virtual 0xFB100380).

    flash_nand_msm_init: bits 1..2 pick the device window (2 -> 0xF9200000, 4 -> 0xF9400000,
    0 -> no NAND). It requires group-3 status bit 1 clear, sets bit 3, then requires bit 1 set,
    and clears bit 3 again. The rising edge of bit 3 therefore raises that status bit here; this
    is inferred from the driver's check, not from documentation.
    """
    OFFSET = 0x380
    MASK = 0x7F
    TEST_BIT = 0x8

    def __init__(self, initial, status):
        if not 0 <= initial <= self.MASK:
            raise ValueError('NAND select word hypothesis must be 7-bit')
        self.initial = initial
        self.value = initial
        self.status = status
        self.writes = []
        self.test_pulses = 0

    def read(self, size):
        if size != 4:
            raise UnsupportedRegister(f'Unsupported NAND select read size {size}')
        return self.value

    def write(self, size, value):
        if size != 4 or value & ~self.MASK:
            raise UnsupportedRegister(f'Unexpected NAND select write {value:#x}/{size}')
        if value & self.TEST_BIT and not self.value & self.TEST_BIT:
            self.status.pending |= 0x2
            self.test_pulses += 1
        self.value = value
        if len(self.writes) < 64:
            self.writes.append(value)

    def state(self):
        return dict(initial_hypothesis=self.initial, value=self.value, first_writes=self.writes,
                    test_bit_raises_status_bit1=True, test_pulses=self.test_pulses)


class MDPRegisters:
    """MDP (display processor) words at physical 0x80000E00..0x80000EFF (guest virtual 0xFAD00E00).

    mdp_hw_init (0x027E7110) mixes halfword and word accesses to the same words, so the window is
    byte-granular. Initial bytes come only from explicit per-word hypotheses; guest writes read back.
    A read touching a byte that is neither hypothesized nor written stops the run. Scripts, DMA,
    status and interrupts are not modeled.
    """
    window = range(0xE00, 0xF00)
    # mdp_read_debug_bus 0x027ECA6E: save +0, write a bus index to +0, read +0x40, restore +0.
    DEBUG_SELECT, DEBUG_DATA = 0x00, 0x40
    # Script completion (mdp_isr 0x027EC278 / mdp_start_script 0x027E7342): +0x04 = 1 starts the
    # script at +0x08; +0x20 enables interrupts; +0x24 bit 1 = script done; +0x28 clears status.
    # tramp 0x99 -> HAL 0x8E -> PIC vector 35 (bank 1, mask 0x400) in the AMSS tables.
    START, SCRIPT, INTEN, STATUS, CLEAR = 0x04, 0x08, 0x20, 0x24, 0x28
    SCRIPT_DONE = 0x2
    PIC_VECTOR = 35
    script_done_modeled = False
    status = 0
    irq_pending = False
    scripts = irqs = 0
    script_log = ()

    def __init__(self, initial=None, debug_bus=None):
        initial = dict(initial or {})
        debug_bus = dict(debug_bus or {})
        for index, value in debug_bus.items():
            if not 0 <= index <= 0xFFFFFFFF or not 0 <= value <= 0xFFFFFFFF:
                raise ValueError('MDP debug bus hypotheses must be 32-bit index=value')
        self.debug_bus = debug_bus
        self.debug_reads = []
        self.bytes = {}
        for offset, value in initial.items():
            if offset % 4 or not 0 <= offset < 0x100 or not 0 <= value <= 0xFFFFFFFF:
                raise ValueError('MDP hypotheses must be word offset 0..0xFC = 32-bit value')
            for i in range(4):
                self.bytes[offset + i] = (value >> (8*i)) & 0xFF
        self.hypotheses = initial
        self.writes = []
        self.reads = []

    def add_hypotheses(self, initial):
        """Add word hypotheses after a resume; bytes the guest already wrote are kept."""
        fresh = MDPRegisters(initial)
        for offset, value in fresh.bytes.items():
            self.bytes.setdefault(offset, value)
        self.hypotheses = {**self.hypotheses, **fresh.hypotheses}

    def enable_script_done(self):
        self.script_done_modeled = True
        self.script_log = []

    def read(self, offset, size):
        rel = offset - 0xE00
        if rel % size:
            raise UnsupportedRegister(f'Unaligned MDP read {offset:#x}/{size}')
        if self.script_done_modeled and rel == self.STATUS and size in (2, 4):
            return self.status
        if (rel, size) == (self.DEBUG_DATA, 4):
            return self.read_debug_bus()
        missing = [rel + i for i in range(size) if rel + i not in self.bytes]
        if missing:
            raise UnsupportedRegister(f'Unknown MDP register {offset:#x}/{size}; use --mdp-reg')
        value = sum(self.bytes[rel + i] << (8*i) for i in range(size))
        if len(self.reads) < 256:
            self.reads.append((rel, size, value))
        return value

    def read_debug_bus(self):
        if any(i not in self.bytes for i in range(4)):
            raise UnsupportedRegister('MDP debug bus read before an index was selected')
        index = sum(self.bytes[i] << (8*i) for i in range(4))
        if index not in self.debug_bus:
            raise UnsupportedRegister(f'Unknown MDP debug bus index {index:#x}; use --mdp-debug-bus')
        if len(self.debug_reads) < 256:
            self.debug_reads.append(index)
        return self.debug_bus[index]

    def write(self, offset, size, value):
        rel = offset - 0xE00
        if rel % size:
            raise UnsupportedRegister(f'Unaligned MDP write {offset:#x}/{size}')
        if rel in range(self.DEBUG_DATA, self.DEBUG_DATA + 4):
            raise UnsupportedRegister(f'Unexpected MDP debug data write {offset:#x}/{size}')
        if self.script_done_modeled and rel == self.CLEAR:
            self.status &= ~value & 0xFFFFFFFF
        for i in range(size):
            self.bytes[rel + i] = (value >> (8*i)) & 0xFF
        if len(self.writes) < 256:
            self.writes.append((rel, size, value))
        if self.script_done_modeled and rel == self.START and value & 1:
            self.scripts += 1
            if len(self.script_log) < 64:
                self.script_log.append(self.word(self.SCRIPT))
            self.status |= self.SCRIPT_DONE
            self.irq_pending = bool(self.word(self.INTEN) & self.SCRIPT_DONE)

    def word(self, rel):
        return sum(self.bytes.get(rel + i, 0) << (8*i) for i in range(4))

    def state(self):
        words = {}
        for rel, byte in self.bytes.items():
            words[rel & ~3] = words.get(rel & ~3, 0) | byte << (8*(rel & 3))
        return dict(hypotheses=self.hypotheses, debug_bus_hypotheses=self.debug_bus,
                    debug_bus_reads=self.debug_reads, words=words, first_writes=self.writes,
                    first_reads=self.reads, written_values_read_back=True,
                    scripts_modeled=False, interrupts_modeled=self.script_done_modeled,
                    script_completion=dict(scripts=self.scripts, irqs=self.irqs, status=self.status,
                                           script_addresses=list(self.script_log),
                                           pic_vector=self.PIC_VECTOR) if self.script_done_modeled else None)


class MDDIHostRegisters:
    """MDDI host words at physical 0x80000800..0x800008FF (guest virtual 0xFAF00800, aliased by the AMSS page table).

    Initial values are explicit per-offset hypotheses. Guest writes read back, except +0x00, which receives
    command-like sequences (0x400, 0xA00, 0x301/0x300, 0x501/0x500) and is never read back. Link,
    status, interrupt and DMA effects are not modeled.
    """
    window = range(0x800, 0x900)
    # Register names and bits follow the Qualcomm MDDI host layout in Linux drivers/video/msm/mddi_hw.h
    # (PAD_CTL 0x68, CORE_VER 0x8C and command 0x0900 match the firmware's own use).
    PRI_PTR, INT, INTEN, REV_PTR, REV_SIZE, STAT, REV_PKT_CNT = 0x08, 0x18, 0x1C, 0x20, 0x24, 0x28, 0x44
    CMD_LINK_ACTIVE, CMD_SEND_REV_ENCAP = 0x0900, 0x0600
    INT_REV_DATA_AVAIL, INT_PRI_LINK_LIST_DONE = 0x0004, 0x8000
    REGISTER_ACCESS = 0x92
    STAT_LINK_ACTIVE = 0x0001
    PIC_VECTOR = 40  # tramp 0x37 -> HAL 0x34 -> PIC vector 40 (bank 1, bit 15) in the AMSS tables

    def __init__(self, initial=None, client_registers=None):
        initial = dict(initial or {})
        client_registers = dict(client_registers or {})
        for address, value in client_registers.items():
            if not 0 <= address <= 0xFFFFFFFF or not 0 <= value <= 0xFFFFFFFF:
                raise ValueError('MDDI client register hypotheses must be 32-bit address=value')
        self.client_registers = client_registers
        self.memory = None  # (read(addr, n) -> bytes, write(addr, data)) wired by the probe for list/buffer DMA
        self.pending_reads = []
        self.rev_write = None
        self.client_reads = []
        for offset, value in initial.items():
            if offset % 4 or not 0 <= offset < 0x100 or not 0 <= value <= 0xFFFFFFFF:
                raise ValueError('MDDI host hypotheses must be word offset 0..0xFC = 32-bit value')
        if 0 in initial:
            raise ValueError('MDDI host +0x00 is command-like; no readable hypothesis is supported')
        self.initial = initial
        self.values = dict(initial)
        self.commands = []
        self.read_log = []
        self.reads = self.writes = 0
        self.int_status = 0
        self.link_active = False
        self.lists = []
        self.forward_items = []
        self.video_packets = []
        self.video_packet_count = 0
        self.video_capture_bytes = 0
        self.client_writes = []
        self.irqs = 0

    list_delay = None
    completion_due = None
    now = None

    def set_list_delay(self, delay, now):
        if not isinstance(delay, int) or delay < 1:
            raise ValueError('MDDI list delay must be a positive instruction count')
        self.list_delay, self.now = delay, now

    def set_short_list_delay(self, delay):
        """Hypothesis: lists without video packets complete after `delay` instructions."""
        if self.list_delay is None or not isinstance(delay, int) or not 1 <= delay <= self.list_delay:
            raise ValueError('MDDI short list delay needs --mddi-list-delay and 1 <= delay <= it')
        self.__dict__['short_list_delay'] = delay

    def complete_due(self, instructions):
        if self.completion_due is not None and instructions >= self.completion_due:
            self.completion_due = None
            self.int_status |= self.INT_PRI_LINK_LIST_DONE

    def irq_pending(self):
        return bool(self.int_status & self.values.get(self.INTEN, 0))

    def read(self, offset, size):
        rel = offset - 0x800
        if size == 4 and rel == self.INT:
            self.reads += 1
            return self.int_status
        if size == 4 and rel == self.STAT:
            self.reads += 1
            return self.STAT_LINK_ACTIVE if self.link_active else 0  # other status bits represented by zero
        if size != 4 or rel == 0 or rel not in self.values:
            raise UnsupportedRegister(f'Unknown MDDI host read +{rel:#x}/{size}; use --mddi-reg')
        self.reads += 1
        if len(self.read_log) < 128:
            self.read_log.append(dict(offset=rel, value=self.values[rel]))
        return self.values[rel]

    def write(self, offset, size, value):
        rel = offset - 0x800
        if size != 4 or rel % 4:
            raise UnsupportedRegister(f'Unknown MDDI host write +{rel:#x}/{size}')
        self.writes += 1
        if rel in (0, self.PRI_PTR, self.INT, self.INTEN) and self.now is not None:
            log = self.__dict__.setdefault('control_log', [])
            log.append((self.now(), rel, value, self.int_status))
            del log[:-64]  # last 64 control writes: (instruction, offset, value, INT before)
        if rel == 0:
            if len(self.commands) < 128:
                self.commands.append(value)
            if value == self.CMD_LINK_ACTIVE:
                self.link_active = True
            elif value == self.CMD_SEND_REV_ENCAP and self.pending_reads:
                self.deliver_reverse_packets()
            return
        if rel == self.INT:
            self.int_status &= ~value  # write-one-to-clear
            return
        if rel == self.STAT:
            raise UnsupportedRegister(f'Unknown MDDI host STAT write {value:#x}')
        self.values[rel] = value
        if rel == self.PRI_PTR and value:
            # Assumption: the forward link list is consumed immediately; packet contents not executed.
            if len(self.lists) < 128:
                self.lists.append(value)
            videos_before = self.video_packet_count
            self.scan_forward_list(value)
            delay = self.list_delay
            short = self.__dict__.get('short_list_delay')
            if short is not None and self.video_packet_count == videos_before:
                delay = short  # no video packet: a few register packets, microseconds on the link
            if self.list_delay is None:
                self.int_status |= self.INT_PRI_LINK_LIST_DONE
            else:
                # Assumption: starting a list clears the done bit of the previous one (the guest
                # ISR masks INTEN, writes PRI_PTR and unmasks; it never writes INT here).
                # Completion becomes visible later (see complete_due).
                self.int_status &= ~self.INT_PRI_LINK_LIST_DONE
                self.completion_due = self.now() + delay
        if rel == self.REV_PTR:
            self.rev_write = value

    def scan_forward_list(self, address):
        """Record register read requests (packet type 0x92, read flag 0x8000) in a forward link list.

        Packed item: flags/header count/data count (16-bit), data pointer at +6,
        next pointer at +10, reserved at +14, packet header at +16.
        """
        if self.memory is None:
            raise UnsupportedRegister('MDDI forward list without guest memory access')
        read, _ = self.memory
        for _ in range(64):
            if not address:
                return
            item = read(address, 0x10 + 0x0E)
            header_count, next_ptr = struct.unpack_from('<H', item, 2)[0], struct.unpack_from('<I', item, 0x0A)[0]
            if header_count >= 4 and struct.unpack_from('<H', item, 18)[0] == 0x10:
                self.video_packet_count += 1
                data_count = struct.unpack_from('<H', item, 4)[0]
                data_ptr = struct.unpack_from('<I', item, 6)[0]
                if len(self.video_packets) < 32768 and self.video_capture_bytes+header_count+data_count <= 16*1024*1024:
                    header = read(address+16, header_count)
                    payload = read(data_ptr, data_count) if data_count else b''
                    self.video_packets.append(dict(descriptor=address, header=header.hex(),
                                                   data_ptr=data_ptr, payload=payload.hex()))
                    self.video_capture_bytes += len(header)+len(payload)
            if len(self.forward_items) < 128:
                self.forward_items.append(dict(address=address, flags=struct.unpack_from('<H', item)[0],
                                               header_count=header_count, next_ptr=next_ptr,
                                               data_count=struct.unpack_from('<H', item, 4)[0],
                                               data_ptr=struct.unpack_from('<I', item, 6)[0],
                                               raw=item.hex()))
            if header_count >= 0x0E:
                length, ptype, client, rw, reg = struct.unpack_from('<HHHHI', item, 0x10)
                if ptype == self.REGISTER_ACCESS and rw & 0x8000:
                    if rw & 0x3FFF != 1:
                        raise UnsupportedRegister(f'MDDI register read of {rw & 0x3FFF} words not modeled')
                    self.pending_reads.append((client, reg))
                elif ptype == self.REGISTER_ACCESS and len(self.client_writes) < 128:
                    data_count = struct.unpack_from('<H', item, 4)[0]
                    data_ptr = struct.unpack_from('<I', item, 6)[0]
                    payload = read(data_ptr, data_count) if data_count else b''
                    self.client_writes.append(dict(client=client, register=reg, rw=rw,
                        payload=payload.hex(), values=list(struct.unpack('<'+'I'*(len(payload)//4), payload))
                        if len(payload)%4 == 0 else None))
            address = next_ptr
        raise UnsupportedRegister('MDDI forward list longer than 64 items')

    def deliver_reverse_packets(self):
        """Write one register-access response per pending read into the REV_PTR ring and raise REV_DATA_AVAIL."""
        _, write = self.memory
        base, size = self.values.get(self.REV_PTR), self.values.get(self.REV_SIZE)
        if base is None or not size or self.rev_write is None:
            raise UnsupportedRegister('MDDI reverse encapsulation without REV_PTR/REV_SIZE')
        count = 0
        for client, reg in self.pending_reads:
            if reg not in self.client_registers:
                raise UnsupportedRegister(f'Unknown MDDI client register {reg:#x}; use --mddi-client-reg')
            value = self.client_registers[reg]
            # length excludes itself: type, client, rw, address, parameter CRC, data word, data CRC.
            packet = struct.pack('<HHHHIHIH', 0x12, self.REGISTER_ACCESS, client, 0xC001, reg, 0, value, 0)
            for byte in packet:
                write(self.rev_write, bytes([byte]))
                self.rev_write += 1
                if self.rev_write >= base + size:
                    self.rev_write = base
            if len(self.client_reads) < 128:
                self.client_reads.append(dict(client=client, register=reg, value=value))
            count += 1
        self.pending_reads = []
        self.values[self.REV_PKT_CNT] = count
        self.int_status |= self.INT_REV_DATA_AVAIL

    def state(self):
        return dict(initial_hypotheses=self.initial, registers=self.values, commands=self.commands,
                    read_log=self.read_log, reads=self.reads, writes=self.writes,
                    int_status=self.int_status, link_active=self.link_active, forward_lists=self.lists,
                    forward_items=self.forward_items,
                    video_packets=self.video_packets, video_packet_count=self.video_packet_count,
                    video_capture_bytes=self.video_capture_bytes,
                    video_packets_dropped=self.video_packet_count-len(self.video_packets),
                    video_payload_capture_only=True,
                    client_write_capture=self.client_writes,
                    irqs_delivered=self.irqs, pic_vector=self.PIC_VECTOR,
                    client_register_hypotheses=self.client_registers, client_reads=self.client_reads,
                    pending_client_reads=self.pending_reads,
                    readback_after_write_modeled=True,
                    link_list_completes_immediately=self.list_delay is None,
                    list_delay_instructions=self.list_delay, completion_due=self.completion_due,
                    short_list_delay_instructions=self.__dict__.get('short_list_delay'),
                    control_log=[dict(at=a, offset=o, value=v, int_before=i)
                                 for a, o, v, i in self.__dict__.get('control_log', [])],
                    forward_packets_executed=False, reverse_packets_modeled=True,
                    reverse_packet_crc_modeled=False,
                    other_status_bits_known=False, dma_modeled=False)


class AdieControl:
    """adie_init words 0x80000A04 (masked RMW) and 0x80000A34 (discarded load, store 1)."""
    mask04 = 0x3EFBF  # bits kept by the first original update (0x0245F264)

    def __init__(self, initial_bits=None):
        if initial_bits is not None and (initial_bits < 0 or initial_bits & ~self.mask04):
            raise ValueError('ADIE 0xA04 bits must fit mask 0x3EFBF')
        self.initial_bits = initial_bits
        self.values = {}
        self.reads = self.writes = self.discarded_reads = 0

    def read(self, offset, size, discarded=False):
        if size != 4:
            raise UnsupportedRegister(f'Unknown ADIE control read {offset:#x}/{size}')
        if offset == 0xA34 and discarded:
            self.discarded_reads += 1
            return 0  # replaced by the original STR of r6=1
        if offset == 0xA04 and offset in self.values:
            self.reads += 1
            return self.values[offset]
        if offset == 0xA04 and self.initial_bits is not None:
            self.reads += 1
            return self.initial_bits  # bits outside 0x3EFBF represented by zero
        raise UnsupportedRegister(f'Unknown ADIE control read {offset:#x}')

    def write(self, offset, size, value):
        if size != 4 or self.initial_bits is None or not (
                (offset == 0xA34 and value == 1) or (offset == 0xA04 and 0 <= value <= 0x3FFFF)):
            raise UnsupportedRegister(f'Unknown ADIE control write {offset:#x}={value:#x}')
        self.values[offset] = value
        self.writes += 1

    def state(self):
        return dict(initial_bits_hypothesis=self.initial_bits, preserved_mask=self.mask04,
                    registers=self.values, reads=self.reads, writes=self.writes,
                    discarded_reads=self.discarded_reads, readback_after_write_modeled=True,
                    analog_effects_modeled=False)


class ExternalCoPorts:
    """Byte control, stream and Co address/data writes from machdep helpers.

    Register identity and read semantics are unverified. Default records writes only.
    Explicit initial-byte hypotheses enable a byte map with write readback;
    status flags, FIFO activity, IRQ and audio output remain unmodeled.
    """
    base, size = 0x38000000, 0x1000

    STATUS_FIFOS_EMPTY = 0x03  # bit 0 immediate FIFO empty, bit 1 delayed FIFO empty (machdep_Wait*FifoEmpty)
    STATUS_READ_READY = 0x40   # polled by _machdep_ReceiveData before reading port +2
    READ_COMMAND = 0x80        # data byte that follows the 7-bit address chunks of a read packet

    # Power-ready status Co 0x80, from the S0189128 machdep_PmEx_* polls after Co 0x66 writes:
    # Vref on (0x66 bit 0 cleared) waits bit 0, amp on (0x66 bit 4 cleared) waits bit 1,
    # amp off (0x66 bit 4 set) waits bit 2.
    POWER_STATUS, POWER_CONTROL = 0x80, 0x66

    # machdep_IntHandler: intermediate index 0 = interrupt flags 0..7, 0x10 = flags 8..15; the
    # handler writes the bits it read back (bit 7 excluded), so written bits clear. Enables: 0x11
    # (flags 0..7, ControlInterrupt) and 0x12 (flags 8..15). MaDevDrv_IrqProc: 0x80 = delayed FIFO.
    FLAGS_LOW, FLAGS_HIGH, ENABLE_LOW, ENABLE_HIGH, FIFO_FLAG = 0x00, 0x10, 0x11, 0x12, 0x80
    # Delayed packets (machdep_SendDelayedPacket: index 1, bytes via +2, then 0x80): delta time,
    # register address in 7-bit groups and data, each field ending with bit 7. A sound ends with
    # 0x1D9 = 0x7F (MaSndDrv_UserEvent end marker), 0x1DF = 0, then 80 60 83 81 (0x1E0 = 1) from
    # MaSndDrv_UpdateSequence. MaSound_ReceiveMessage treats 0x7F as end of sequence.
    # Hypotheses: a drained 0x1D9 write raises SoftInt3 (flag 0x800, data in index 0x16; the
    # handler that clears the driver's end-of-sequence state), and 0x1E0 = 1 stops the sequencer:
    # bit 0 of index 0x26, polled by machdep_WaitSequencerStop, clears.
    DELAYED_INDEX = 1
    SOFT_INT_REGISTERS = {0x1D9: (0x10, 0x08, 0x16)}  # register -> (flag index, bit, data index)
    SEQUENCER_CONTROL, STOP_REGISTER = 0x26, 0x1E0

    def __init__(self, initial=None, host_status=False, internal_registers=None, power_ready=False,
                 intermediate_registers=None):
        self.irq_delay = None
        self.irq_flags = {self.FLAGS_LOW: 0, self.FLAGS_HIGH: 0}
        self.irq_clock = None
        self.fifo_activity = 0
        self.irq_flag_reads = 0
        self.delayed = None  # parser state: [field, address, shift]
        self.soft_pending = []
        self.soft_raised = 0
        if initial is not None and any(not 0 <= a <= 0xFF or not 0 <= v <= 0xFF for a, v in initial.items()):
            raise ValueError('External Co initial registers require byte address=byte value')
        if power_ready and (initial is None or self.POWER_CONTROL not in initial):
            raise ValueError('MA power-ready status needs a Co 0x66 hypothesis')
        self.power_ready = power_ready
        self.power_reads = 0
        # MaDevDrv_Read/WriteIntermediateReg: status port <- register (low 6 bits), data via +2,
        # then status <- 0x80. Index 3 is the packet channel of _machdep_ReceiveData.
        if intermediate_registers is not None and (not host_status or any(
                not 0 <= a <= 0x3F or a == 3 or not 0 <= v <= 0xFF for a, v in intermediate_registers.items())):
            raise ValueError('MA intermediate registers need the host status model and index 0..0x3F (not 3)=byte')
        self.intermediate = None if intermediate_registers is None else dict(intermediate_registers)
        self.intermediate_selected = None
        self.intermediate_log = []
        if internal_registers is not None and (not host_status or any(not 0 <= a < 0x6000 or not 0 <= v <= 0xFF for a, v in internal_registers.items())):
            raise ValueError('MA internal registers need the host status model and address<0x6000=byte')
        self.initial = None if initial is None else dict(initial)
        self.host_status = host_status
        self.internal = None if internal_registers is None else dict(internal_registers)
        self.read_mode = False
        self.packet_address = None
        self.packet_shift = 0
        self.packet_done = False
        self.read_ready = False
        self.packet_reads = []
        self.status_reads = 0
        self.registers = {} if initial is None else dict(initial)
        self.reads = 0
        self.read_log = []
        self.selected = None
        self.writes = 0
        self.port_write_counts = {}
        self.history = []
        self.register_writes = {}

    def enable_irq(self, delay, clock):
        """Hypothesis: the delayed FIFO drains `delay` instructions after the last port write."""
        if self.intermediate is None:
            raise ValueError('--ma-irq needs the MA intermediate register model (--ma-intermediate-reg)')
        if not isinstance(delay, int) or delay <= 0:
            raise ValueError('--ma-irq needs a positive instruction delay')
        self.irq_delay, self.irq_clock = delay, clock
        self.irq_flags = getattr(self, 'irq_flags', None) or {self.FLAGS_LOW: 0, self.FLAGS_HIGH: 0}
        self.fifo_activity = clock()
        self.irq_flag_reads = getattr(self, 'irq_flag_reads', 0)
        self.delayed = getattr(self, 'delayed', None)
        self.soft_pending = getattr(self, 'soft_pending', None) or []
        self.soft_raised = getattr(self, 'soft_raised', 0)

    def fifo_drained(self):
        return self.irq_clock() >= self.fifo_activity + self.irq_delay

    def delayed_byte(self, value):
        field, address, shift = self.delayed
        if field == 'time':
            if value & 0x80:
                self.delayed = ['address', 0, 0]
            return
        if field == 'address':
            address |= (value & 0x7F) << shift
            self.delayed = ['data', address, 0] if value & 0x80 else ['address', address, shift + 7]
            return
        log = self.__dict__.setdefault('delayed_writes', {})
        entry = log.setdefault(address, [0, []])
        entry[0] += 1
        if len(entry[1]) < 16:
            entry[1].append(value & 0x7F)
        if address in self.SOFT_INT_REGISTERS or address == self.STOP_REGISTER:
            self.soft_pending.append((address, value & 0x7F))
        self.delayed = ['time', 0, 0] if value & 0x80 else ['data', address + 1, 0]

    def flags(self, index):
        if self.soft_pending and self.fifo_drained():
            for address, data in self.soft_pending:
                if address == self.STOP_REGISTER:
                    if data & 1 and self.SEQUENCER_CONTROL in self.intermediate:
                        self.intermediate[self.SEQUENCER_CONTROL] &= ~1
                    continue
                flag_index, bit, data_index = self.SOFT_INT_REGISTERS[address]
                self.irq_flags[flag_index] |= bit
                self.intermediate[data_index] = data
                self.soft_raised += 1
            self.soft_pending = []
        value = self.irq_flags[index]
        if index == self.FLAGS_LOW and self.fifo_drained():
            value |= self.FIFO_FLAG
        return value

    def irq_asserted(self):
        if self.irq_delay is None:
            return False
        return bool(self.flags(self.FLAGS_LOW) & self.intermediate.get(self.ENABLE_LOW, 0)
                    or self.flags(self.FLAGS_HIGH) & self.intermediate.get(self.ENABLE_HIGH, 0))

    def add_hypotheses(self, initial):
        """Add Co register hypotheses after a resume; values the guest already wrote are kept."""
        if any(not 0 <= a <= 0xFF or not 0 <= v <= 0xFF for a, v in initial.items()):
            raise ValueError('External Co initial registers require byte address=byte value')
        self.initial = {**(self.initial or {}), **initial}
        for address, value in initial.items():
            self.registers.setdefault(address, value)

    def read(self, offset, size):
        if self.host_status and size == 1 and offset == 0:
            self.status_reads += 1
            return self.STATUS_FIFOS_EMPTY | (self.STATUS_READ_READY if self.read_ready else 0)
        if (self.irq_delay is not None and size == 1 and offset == 2
                and self.intermediate_selected in self.irq_flags):
            self.irq_flag_reads += 1
            value = self.flags(self.intermediate_selected)
            if len(self.intermediate_log) < 128:
                self.intermediate_log.append(dict(op='read', index=self.intermediate_selected, value=value))
            return value
        if (self.host_status and size == 1 and offset == 2 and self.intermediate is not None
                and self.intermediate_selected is not None):
            if self.intermediate_selected not in self.intermediate:
                raise UnsupportedRegister(f'Unknown MA intermediate register read {self.intermediate_selected:#x}; use --ma-intermediate-reg')
            value = self.intermediate[self.intermediate_selected]
            if len(self.intermediate_log) < 128:
                self.intermediate_log.append(dict(op='read', index=self.intermediate_selected, value=value))
            return value
        if self.host_status and size == 1 and offset == 2:
            if not self.read_ready or self.internal is None or self.packet_address not in self.internal:
                raise UnsupportedRegister(f'Unknown MA internal register read {self.packet_address!r}; use --ma-reg explicitly')
            value = self.internal[self.packet_address]
            self.read_ready = False
            if len(self.packet_reads) < 128:
                self.packet_reads.append(dict(address=self.packet_address, value=value))
            return value
        if self.power_ready and (offset, size) == (6, 1) and self.selected == self.POWER_STATUS:
            control = self.registers[self.POWER_CONTROL]
            self.power_reads += 1
            return ((0 if control & 0x01 else 0x01) | (0 if control & 0x10 else 0x02)
                    | (0x04 if control & 0x10 else 0))
        if offset != 6 or size != 1 or self.initial is None or self.selected not in self.registers:
            raise UnsupportedRegister(f'Unknown external Co port read {offset:#x}/{size}; selected={self.selected!r}, use --co-reg explicitly')
        value = self.registers[self.selected]
        self.reads += 1
        if len(self.read_log) < 128:
            self.read_log.append(dict(address=self.selected, value=value))
        return value

    def write(self, offset, size, value):
        if size != 1 or offset not in (0, 2, 4, 6) or not 0 <= value <= 0xFF:
            raise UnsupportedRegister(f'Unknown external Co port write {offset:#x}/{size}')
        if offset == 6 and self.selected is None:
            raise UnsupportedRegister('External Co data written without selected address')
        if self.host_status and offset == 0:
            # _machdep_ReceiveData: status 3 opens a read packet; 0x41 then 0x80 close it.
            if value & 0x7F == 3:
                self.read_mode, self.packet_address, self.packet_shift = True, 0, 0
                self.packet_done = self.read_ready = False
            elif value & 0x7F == 0:
                self.read_mode = False
            if self.intermediate is not None:
                index = value & 0x7F
                self.intermediate_selected = index if 0 < index <= 0x3F and index != 3 else None
                if self.irq_delay is not None and value == self.FLAGS_LOW:
                    self.intermediate_selected = self.FLAGS_LOW  # 0x80 deselects, 0 selects flags
                if self.irq_delay is not None:
                    self.delayed = ['time', 0, 0] if index == self.DELAYED_INDEX else None
        elif self.irq_delay is not None and offset == 2 and self.delayed is not None:
            self.delayed_byte(value)
            self.intermediate[self.DELAYED_INDEX] = value
        elif (self.irq_delay is not None and offset == 2
                and self.intermediate_selected in self.irq_flags):
            self.irq_flags[self.intermediate_selected] &= ~value
            if len(self.intermediate_log) < 128:
                self.intermediate_log.append(dict(op='clear', index=self.intermediate_selected, value=value))
        elif (self.host_status and offset == 2 and self.intermediate is not None
                and self.intermediate_selected is not None):
            self.intermediate[self.intermediate_selected] = value
            if len(self.intermediate_log) < 128:
                self.intermediate_log.append(dict(op='write', index=self.intermediate_selected, value=value))
        elif self.host_status and offset == 2 and self.read_mode:
            if not self.packet_done:
                self.packet_address |= (value & 0x7F) << self.packet_shift
                self.packet_shift += 7
                self.packet_done = bool(value & 0x80)
            elif value == self.READ_COMMAND:
                self.read_ready = True
            else:
                raise UnsupportedRegister(f'Unknown MA read packet byte {value:#x} after address {self.packet_address:#x}')
        if offset == 4:
            self.selected = value
        elif offset == 6:
            self.register_writes[self.selected] = value
            if self.initial is not None:
                self.registers[self.selected] = value
        self.writes += 1
        if self.irq_delay is not None and offset == 2:
            self.fifo_activity = self.irq_clock()
        self.port_write_counts[offset] = self.port_write_counts.get(offset, 0) + 1
        if len(self.history) < 128:
            self.history.append(dict(offset=offset, value=value, selected_address=self.selected))

    def state(self):
        irq = None if getattr(self, 'irq_delay', None) is None else dict(
            fifo_drain_delay_hypothesis=self.irq_delay, flags=dict(self.irq_flags),
            flag_reads=self.irq_flag_reads, asserted=self.irq_asserted(),
            soft_interrupt_registers_hypothesis={hex(a): dict(flag_index=f, bit=b, data_index=d)
                                                 for a, (f, b, d) in self.SOFT_INT_REGISTERS.items()},
            soft_interrupts_raised=self.soft_raised,
            delayed_writes={hex(a): dict(count=c, first_values=v) for a, (c, v)
                            in sorted(getattr(self, 'delayed_writes', {}).items()) if a >= 0x1C0})
        return dict(irq_model=irq, initial_register_hypotheses=self.initial, known_registers=self.registers,
                    selected_address=self.selected, writes=self.writes, reads=self.reads, read_log=self.read_log,
                    write_history=self.history, last_register_writes=self.register_writes,
                    port_write_counts=self.port_write_counts, command_effects_modeled=False,
                    readback_modeled=self.initial is not None, status_modeled=self.host_status,
                    status_reads=self.status_reads, internal_register_hypotheses=self.internal,
                    packet_reads=self.packet_reads, fifo_modeled=False,
                    audio_output_modeled=False, irq_delivery_modeled=irq is not None,
                    power_ready_modeled=self.power_ready, power_status_reads=self.power_reads,
                    intermediate_registers=self.intermediate, intermediate_log=self.intermediate_log)


class UIMInitializationRegisters:
    """Finite full writes from uim_dev_init/helpers; no card, status or command effects."""
    base, size = 0x80004000, 0x1000
    offsets = (0x100, 0x104, 0x108, 0x110, 0x114, 0x118, 0x11C,
               0x128, 0x12C, 0x130, 0x134, 0x138, 0x13C)

    RX_WATERMARK = 0x120  # msm_serial layout at UART base +0x100: RFWR (+0x20)

    STATUS = 0x108  # SR (+0x08): RXRDY bit 0, RXFULL 1, TXRDY 2, TXEMT 3, error bits 4..7

    def __init__(self, no_card=False, status_word=None):
        if status_word is not None and (not no_card or not 0 <= status_word <= 0xFF or status_word & 0x3):
            raise ValueError('UIM status seed needs the no-card model and an empty RX FIFO (bits 0/1 clear)')
        self.no_card = no_card
        self.status_word = status_word
        self.status_reads = 0
        self.last_writes = {}
        self.writes = 0
        self.history = []

    windows = ()

    def read(self, offset, size):
        for window in self.windows:
            if window.owns(self.base + offset):
                return window.read(self.base + offset, size)
        if (offset, size) == (self.STATUS, 4) and self.status_word is not None:
            self.status_reads += 1
            return self.status_word
        raise UnsupportedRegister(f'Unknown UIM read {offset:#x}/{size}; no status or readback modeled')

    def write(self, offset, size, value):
        for window in self.windows:
            if window.owns(self.base + offset):
                return window.write(self.base + offset, size, value)
        allowed = self.offsets + ((self.RX_WATERMARK,) if self.no_card else ())
        if size != 4 or offset not in allowed or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister(f'Unknown UIM initialization write {offset:#x}/{size}')
        self.last_writes[offset] = value
        self.writes += 1
        if len(self.history) < 128:
            self.history.append(dict(offset=offset, value=value))

    def state(self):
        return dict(last_writes=self.last_writes, writes=self.writes, write_history=self.history,
                    readback_modeled=False, command_effects_modeled=False,
                    no_card_hypothesis=self.no_card, status_word_hypothesis=self.status_word,
                    status_reads=self.status_reads, card_presence_known=False, card_responses_modeled=False, irq_delivery_modeled=False)


class USBSecondaryCommand:
    """Guarded second-core +0x140 OR update and captured +0x184 startup write."""
    base = 0x80003000
    size = 0x1000

    # Capability fields: offset -> (size, verified HAL reader PC).
    CAPABILITY_FIELDS = {0x100: (1, 0x01B086B6), 0x102: (2, 0x01B086C6), 0x104: (4, 0x01B086D6),
                         0x108: (4, 0x01B086D6)}
    HAL_READ32, HAL_WRITE32 = 0x01B086D6, 0x01B0870C
    # Retained operational registers: offset -> allowed bits (alignment of list bases enforced by mask).
    HOST_RETAINED = {0x148: 0x3F, 0x180: 0x1}
    # List base registers: reserved low bits are ignored by EHCI hardware, so they are not stored.
    HOST_LIST_BASES = {0x154: 0xFFFFF000, 0x158: 0xFFFFFFE0}

    PORTSC_WRITABLE = 0xC1F0D000  # PTS, PFSC, PHCD, WKOC/WKDS/WKCN, PIC, PP
    PORTSC_W1C = 0x2A              # CSC, PEC, OCC acknowledgements (no events are generated)

    def __init__(self, initial_word, capability=None, controller_reset=False, host_operational=False,
                 portsc_status=None):
        if not isinstance(initial_word, int) or not 0 <= initial_word <= 0xFFFFFFFF:
            raise ValueError('Secondary USB command seed must be an explicit 32-bit word')
        capability = dict(capability or {})
        for offset, value in capability.items():
            if offset not in self.CAPABILITY_FIELDS or not 0 <= value < 1 << (8*self.CAPABILITY_FIELDS[offset][0]):
                raise ValueError(f'Unsupported second-core capability seed {offset:#x}={value:#x}')
        self.capability = capability
        self.capability_reads = {offset: 0 for offset in capability}
        self.initial_word = self.word = initial_word
        self.controller_reset = controller_reset
        if host_operational and not controller_reset:
            raise ValueError('Second-core host registers require the reset acknowledgement model')
        self.host_operational = host_operational
        if portsc_status is not None and (not host_operational or not isinstance(portsc_status, int)
                                          or not 0 <= portsc_status <= 0xFFFFFFFF
                                          or portsc_status & (self.PORTSC_WRITABLE | self.PORTSC_W1C)):
            raise ValueError('Second-core PORTSC status needs host registers and must avoid writable/W1C bits')
        self.portsc_status = portsc_status
        self.portsc_controls = None
        self.portsc_writes = []
        self.portsc_reads = 0
        from .usb_phy import USBModeRegister
        self.mode = USBModeRegister() if host_operational else None
        self.host_registers = {}
        self.host_writes = []
        self.status_reads = 0
        self.reset_busy_reads_left = 0
        self.reset_requests = 0
        self.reset_poll_reads = 0
        self.command_writes = []
        self.reads = 0
        self.writes = []
        self.port_setup_writes = []

    def read(self, offset, size, pc):
        if offset in self.capability and (size, pc) == self.CAPABILITY_FIELDS[offset]:
            self.capability_reads[offset] += 1
            return self.capability[offset]
        if self.host_operational and size == 4 and pc == self.HAL_READ32:
            if offset == 0x184 and self.portsc_status is not None and self.portsc_controls is not None:
                self.portsc_reads += 1
                return self.portsc_controls | self.portsc_status
            if offset == 0x144:
                # USBSTS: only HCHalted, derived from Run/Stop; no schedule, port or interrupt events.
                self.status_reads += 1
                return 0 if self.word & 1 else 0x1000
            if offset == 0x1A8:
                return self.mode.read()
            if offset in self.host_registers:
                return self.host_registers[offset]
        ehci_path = bool(self.capability) or self.controller_reset
        if (offset, size) != (0x140, 4) or pc not in ((0x01B0873A, 0x01B086D6) if ehci_path else (0x01B0873A,)):
            raise UnsupportedRegister(f'Unknown secondary USB read {offset:#x}/{size} at {pc:#x}')
        self.reads += 1
        if self.reset_busy_reads_left:
            self.reset_busy_reads_left -= 1
            self.reset_poll_reads += 1
            return self.word | 2
        return self.word

    def write(self, offset, size, value, pc):
        if (offset, size, value, pc) == (0x184, 4, 0xC1000000, 0x01B0870C) and self.portsc_controls is None:
            if len(self.port_setup_writes) < 64:
                self.port_setup_writes.append(value)
            if self.portsc_status is not None:
                self.portsc_controls = value & self.PORTSC_WRITABLE
            return
        if self.portsc_status is not None and (offset, size, pc) == (0x184, 4, self.HAL_WRITE32):
            if self.portsc_controls is None or value & ~(self.PORTSC_WRITABLE | self.PORTSC_W1C | 0x4):
                raise UnsupportedRegister(f'Unsupported second-core PORTSC write {value:#x}')
            if value & 0x4 and not self.portsc_status & 0x4:
                raise UnsupportedRegister('Second-core PORTSC port enable cannot be set by software')
            before = self.portsc_controls | self.portsc_status
            self.portsc_controls = value & self.PORTSC_WRITABLE
            if len(self.portsc_writes) < 64:
                self.portsc_writes.append(dict(value=value, before=before, after=self.portsc_controls | self.portsc_status))
            return
        if self.host_operational and size == 4 and pc == self.HAL_WRITE32 and offset != 0x140:
            if offset == 0x1A8:
                self.mode.write(value)
            elif offset in self.HOST_LIST_BASES:
                self.host_registers[offset] = value & self.HOST_LIST_BASES[offset]
            elif offset in self.HOST_RETAINED and not value & ~self.HOST_RETAINED[offset]:
                self.host_registers[offset] = value
            elif offset == 0x144 and not value & ~0x3F:
                pass  # W1C acknowledgements; no status events are ever raised by this model.
            else:
                raise UnsupportedRegister(f'Unknown secondary USB write {offset:#x}/{size}={value:#x} at {pc:#x}')
            if len(self.host_writes) < 64:
                self.host_writes.append(dict(offset=offset, value=value))
            return
        if (self.host_operational and (offset, size, pc) == (0x140, 4, self.HAL_WRITE32)
                and value not in (0, 2) and not value & 2 and not value & ~0x08FF0B3D):
            # Run/Stop, schedule enables, frame list size, ITC and the firmware's bit 27; no schedule execution.
            if self.reset_busy_reads_left:
                raise UnsupportedRegister('Second USB core command write while reset is pending')
            self.word = value
            if len(self.command_writes) < 64:
                self.command_writes.append(value)
            return
        if self.controller_reset and (offset, size, pc) == (0x140, 4, 0x01B0870C) and value in (0, 2):
            # ehci_reset: stop (0), then HCRESET (2) acknowledged after one busy poll; word clears.
            if self.reset_busy_reads_left:
                raise UnsupportedRegister('Second USB core command write while reset is pending')
            if value == 2:
                self.reset_requests += 1
                self.reset_busy_reads_left = 1
            self.word = 0
            if len(self.command_writes) < 64:
                self.command_writes.append(value)
            return
        if ((offset, size, pc) != (0x140, 4, 0x01B0873E)
                or value != self.word | 0x08000000):
            raise UnsupportedRegister(f'Unknown secondary USB write {offset:#x}/{size}={value:#x} at {pc:#x}')
        before, self.word = self.word, value
        if len(self.writes) < 64:
            self.writes.append(dict(before=before, after=value))

    def state(self):
        return dict(initial_word_hypothesis=self.initial_word, word=self.word,
                    reads=self.reads, writes=self.writes, hardware_effects_modeled=False,
                    port_setup_writes=self.port_setup_writes, port_setup_readback_modeled=False,
                    capability_hypothesis={f'{k:#x}': v for k, v in self.capability.items()},
                    capability_reads={f'{k:#x}': v for k, v in self.capability_reads.items()},
                    controller_reset=dict(ack_modeled=self.controller_reset, command_writes=self.command_writes,
                                          requests=self.reset_requests, busy_polls=self.reset_poll_reads,
                                          timing_hypothesis='one busy poll then completion',
                                          register_reset_effects_modeled=False),
                    host_operational=dict(enabled=self.host_operational,
                                          registers={f'{k:#x}': v for k, v in self.host_registers.items()},
                                          mode_register=self.mode.state() if self.mode else None,
                                          writes=self.host_writes, status_reads=self.status_reads,
                                          hchalted_from_run_stop=self.host_operational,
                                          schedule_execution_modeled=False, port_events_modeled=False,
                                          irq_delivery_modeled=False),
                    portsc=dict(status_hypothesis=self.portsc_status, controls=self.portsc_controls,
                                reads=self.portsc_reads, writes=self.portsc_writes,
                                connect_events_modeled=False, port_reset_modeled=False))


class USBStartupControl:
    """Captured USB startup, guarded A68 update and optional seeded PHY byte reads."""
    base = 0x80002000
    size = 0x1000
    PORTSC_CONTROL_MASK = 0xC1800000  # PTS[31:30], PFSC 24, PHCD 23: software-written fields.
    # AHB vendor words changed by hsu_conf_sel_stack_utils_enable_perf_boost through HAL RMW helpers:
    # +0x90 AhbBurstMode[2:0], +0x98 XtorBypass(0)/GrantStolen(1)/HprotMode[3:2], +0x9C TxBufCollision(5).
    AHB_FIELDS = {0x90: 0x7, 0x98: 0xF, 0x9C: 0x20}
    RMW_READ_PCS = (0x01B0873A, 0x01B08760, 0x01B08788)
    LPM_COMMAND_MASK = 0x60000000

    def __init__(self, phy_a68_bits=None, phy_registers=None, phy_function_control=None, controller_reset=False, otgsc_word=None, mode_register=False, portsc_controls=False, phy_vendor_writes=False, interrupt_mask=False, caplength_byte=None, hciversion_halfword=None, hcsparams_word=None, hwdevice_word=None, portsc_status=None, ahb_config=None, phy_interface_control=None, lpm_command_bits=False):
        if phy_a68_bits is not None and not 0 <= phy_a68_bits <= 0x1F:
            raise ValueError('USB PHY A68 preserved bits must fit 0x1F')
        self.write_count = 0
        self.writes = []
        self.phy_a68_bits = phy_a68_bits
        self.phy_a68_word = phy_a68_bits
        self.phy_a68_reads = 0
        self.phy_a68_writes = []
        if phy_registers is not None and any(not 0 <= a <= 0xFF or not 0 <= v <= 0xFF
                                             for a, v in phy_registers.items()):
            raise ValueError('USB PHY register hypotheses require byte addresses/values')
        from .usb_phy import ULPIFunctionControl, USBModeRegister, USBOTGStatus, USBInterruptMask
        self.otgsc = USBOTGStatus(otgsc_word) if otgsc_word is not None else None
        self.mode = USBModeRegister() if mode_register else None
        self.interrupt_mask = USBInterruptMask() if interrupt_mask else None
        if caplength_byte is not None and (not 4 <= caplength_byte <= 0xFC or caplength_byte & 3):
            raise ValueError('USB CAPLENGTH must be a positive DWORD-aligned byte')
        self.caplength_byte = caplength_byte
        self.caplength_reads = 0
        if hciversion_halfword is not None and (not isinstance(hciversion_halfword, int)
                                               or not 0 <= hciversion_halfword <= 0xFFFF):
            raise ValueError('USB HCIVERSION must fit an explicit 16-bit halfword')
        self.hciversion_halfword = hciversion_halfword
        self.hciversion_reads = 0
        if hcsparams_word is not None and (not isinstance(hcsparams_word, int)
                                          or not 0 <= hcsparams_word <= 0xFFFFFFFF):
            raise ValueError('USB HCSPARAMS must fit an explicit 32-bit word')
        self.hcsparams_word = hcsparams_word
        self.hcsparams_reads = 0
        if hwdevice_word is not None and (not isinstance(hwdevice_word, int)
                                          or not 0 <= hwdevice_word <= 0x3F):
            raise ValueError('USB HWDEVICE seed must fit DC bit 0 and DEVEP bits 5:1')
        self.hwdevice_word = hwdevice_word
        self.hwdevice_reads = 0
        self.portsc_controls = portsc_controls
        ahb_config = dict(ahb_config or {})
        if any(o not in self.AHB_FIELDS or not 0 <= v <= 0xFFFFFFFF for o, v in ahb_config.items()):
            raise ValueError('USB AHB config seeds only for +0x90/+0x98/+0x9C 32-bit words')
        self.ahb_initial = dict(ahb_config)
        self.ahb_words = dict(ahb_config)
        self.ahb_writes = []
        if portsc_status is not None and (not portsc_controls or not isinstance(portsc_status, int)
                                          or not 0 <= portsc_status <= 0xFFFFFFFF
                                          or portsc_status & self.PORTSC_CONTROL_MASK):
            raise ValueError('PORTSC status seed requires control model and must exclude PTS/PFSC/PHCD')
        self.portsc_status = portsc_status
        self.portsc_full_reads = 0
        if phy_vendor_writes and phy_registers is None:
            raise ValueError('PHY vendor writes require explicit --usb-phy-reg seeds')
        self.phy_vendor_writes = phy_vendor_writes
        self.phy_vendor_history = []
        self.portsc_control_word = None
        self.portsc_masked_reads = []
        self.function_control = (ULPIFunctionControl(phy_function_control)
                                 if phy_function_control is not None else None)
        if self.function_control and phy_registers is not None and any(a in phy_registers for a in (4, 5, 6)):
            raise ValueError('ULPI Function Control aliases conflict with explicit PHY register seeds')
        from .usb_phy import ULPIInterfaceControl
        self.interface_control = (ULPIInterfaceControl(phy_interface_control)
                                  if phy_interface_control is not None else None)
        if self.interface_control and phy_registers is not None and any(a in phy_registers for a in (7, 8, 9)):
            raise ValueError('ULPI Interface Control aliases conflict with explicit PHY register seeds')
        self.phy_registers = (None if phy_registers is None and self.function_control is None
                              and self.interface_control is None else dict(phy_registers or {}))
        self.phy_register_seeds = None if self.phy_registers is None else dict(self.phy_registers)
        self.viewport_word = None
        self.viewport_reads = 0
        self.viewport_events = []
        self.controller_reset = controller_reset
        self.reset_requested = False
        self.reset_busy_reads_left = 0
        if lpm_command_bits and not controller_reset:
            raise ValueError('USBCMD LPM bits need the controller reset model (known post-reset word)')
        self.lpm_command_bits = lpm_command_bits
        self.command_vendor_bits = 0
        self.command_setbits = []
        self.reset_write_count = 0
        self.reset_poll_reads = 0

    def read_phy_control(self, offset, size, pc):
        if self.phy_a68_bits is None or (offset, size, pc) != (0xA68, 4, 0x0183071E):
            raise UnsupportedRegister(f'Unknown USB PHY control read {offset:#x}/{size} at {pc:#x}')
        self.phy_a68_reads += 1
        return self.phy_a68_word

    def write_phy_control(self, offset, size, value, pc):
        if (self.phy_a68_bits is None or (offset, size, pc) != (0xA68, 4, 0x01830724)
                or not 0 <= value <= 0x1F):
            raise UnsupportedRegister(f'Unknown USB PHY control write {offset:#x}/{size}={value:#x} at {pc:#x}')
        self.phy_a68_word = value
        if len(self.phy_a68_writes) < 64:
            self.phy_a68_writes.append(value)

    def write(self, offset, size, value):
        if size == 4 and offset in self.ahb_words:
            changed = value ^ self.ahb_words[offset]
            if changed & ~self.AHB_FIELDS[offset] or not 0 <= value <= 0xFFFFFFFF:
                raise UnsupportedRegister(f'USB AHB word {offset:#x} write {value:#x} changes bits outside known fields')
            if len(self.ahb_writes) < 64:
                self.ahb_writes.append(dict(offset=offset, before=self.ahb_words[offset], after=value))
            self.ahb_words[offset] = value
            self.write_count += 1
            return
        if (offset, size) == (0x148, 4) and self.interrupt_mask is not None:
            self.interrupt_mask.write(value)
        elif (offset, size) == (0x1A4, 4) and self.otgsc is not None:
            self.otgsc.write(value)
        elif (offset, size) == (0x1A8, 4) and self.mode is not None:
            self.mode.write(value)
        elif (offset, size, value) == (0x140, 4, 2) and self.controller_reset:
            if self.reset_busy_reads_left:
                raise UnsupportedRegister('USB reset requested again while reset is pending')
            if self.interrupt_mask is not None:
                self.interrupt_mask.invalidate()
            self.reset_requested = True
            self.reset_busy_reads_left = 1
            self.reset_write_count += 1
            self.command_vendor_bits = 0
        elif ((offset, size) == (0x140, 4) and self.lpm_command_bits and self.reset_requested
              and not self.reset_busy_reads_left and value & ~self.LPM_COMMAND_MASK == 0
              and value & self.command_vendor_bits == self.command_vendor_bits):
            # SetBits(1<<30 / 1<<29) from hsu_os_bus_enter_lpm (msm_otg: ULPI_STP_CTRL, ASYNC_INTR_CTRL).
            if len(self.command_setbits) < 64:
                self.command_setbits.append(dict(before=self.command_vendor_bits, after=value))
            self.command_vendor_bits = value
        elif offset == 0x170 and size == 4 and self.phy_registers is not None:
            if not 0 <= value <= 0xFFFFFFFF:
                raise UnsupportedRegister(f'Unsupported USB PHY command {value:#x}')
            address = (value >> 16) & 0xFF
            if value & 0xFF00FFFF == 0x40000000:
                operation = 'read'
                if self.function_control and address in self.function_control.addresses:
                    data = self.function_control.read(address)
                elif self.interface_control and address in self.interface_control.addresses:
                    data = self.interface_control.read(address)
                elif address in self.phy_registers:
                    data = self.phy_registers[address]
                else:
                    raise UnsupportedRegister(f'Unknown USB PHY register {address:#x}; seed explicitly with --usb-phy-reg')
                response = (value & ~0x40000000) | (data << 8)
            elif value & 0xFF00FF00 == 0x60000000:
                operation, data = 'write', value & 0xFF
                if self.function_control and address in self.function_control.addresses:
                    self.function_control.write(address, data)
                elif self.interface_control and address in self.interface_control.addresses:
                    self.interface_control.write(address, data)
                elif self.phy_vendor_writes and 0x30 <= address <= 0x3F and address in self.phy_registers:
                    if len(self.phy_vendor_history) < 64:
                        self.phy_vendor_history.append(dict(address=address, before=self.phy_registers[address], after=data))
                    self.phy_registers[address] = data
                else:
                    raise UnsupportedRegister(f'Unknown USB PHY write {address:#x}={data:#x}')
                response = value & ~0x40000000
            else:
                raise UnsupportedRegister(f'Unsupported USB PHY command {value:#x}; only port-0 byte commands modeled')
            self.viewport_word = response
            if len(self.viewport_events) < 64:
                self.viewport_events.append(dict(command=value, address=address, data=data,
                                                 response=self.viewport_word, operation=operation))
        elif ((offset, size) == (0x184, 4) and self.portsc_status is not None
              and self.portsc_control_word is not None
              and value == self.portsc_control_word | self.portsc_status | (1 << 23)):
            # SetBits(PHCD) from hsu_os_bus_enter_phy_into_lpm; PHY suspend itself is not modeled.
            self.portsc_control_word |= 1 << 23
        elif (offset, size, value) == (0x184, 4, 0x80000000):
            if self.portsc_controls:
                self.portsc_control_word = value & self.PORTSC_CONTROL_MASK
        else:
            raise UnsupportedRegister(f'Unknown USB startup write {offset:#x}/{size}={value:#x}')
        self.write_count += 1
        if len(self.writes) < 64:
            self.writes.append(dict(offset=offset, value=value))

    def read_portsc_masked(self, mask):
        """PORTSC via the masked HAL reader: only retained control fields may be observed."""
        visible = self.PORTSC_CONTROL_MASK if self.portsc_status is None else 0xFFFFFFFF
        if (not self.portsc_controls or self.portsc_control_word is None
                or not mask or mask & ~visible):
            raise UnsupportedRegister(f'PORTSC masked read {mask:#x} outside written control fields')
        word = self.portsc_control_word | (self.portsc_status or 0)
        if len(self.portsc_masked_reads) < 64:
            self.portsc_masked_reads.append(dict(mask=mask, value=word & mask))
        return word

    def read(self, offset, size):
        if size == 4 and offset in self.ahb_words:
            return self.ahb_words[offset]
        if (offset, size) == (0x184, 4) and self.portsc_status is not None:
            if self.portsc_control_word is None:
                raise UnsupportedRegister('PORTSC full read before control fields were written')
            self.portsc_full_reads += 1
            return self.portsc_control_word | self.portsc_status
        if (offset, size) == (0x00C, 4) and self.hwdevice_word is not None:
            self.hwdevice_reads += 1
            return self.hwdevice_word
        if (offset, size) == (0x104, 4) and self.hcsparams_word is not None:
            self.hcsparams_reads += 1
            return self.hcsparams_word
        if (offset, size) == (0x102, 2) and self.hciversion_halfword is not None:
            self.hciversion_reads += 1
            return self.hciversion_halfword
        if (offset, size) == (0x100, 1) and self.caplength_byte is not None:
            self.caplength_reads += 1
            return self.caplength_byte
        if (offset, size) == (0x148, 4) and self.interrupt_mask is not None:
            return self.interrupt_mask.read()
        if (offset, size) == (0x1A4, 4) and self.otgsc is not None:
            return self.otgsc.read()
        if (offset, size) == (0x1A8, 4) and self.mode is not None:
            return self.mode.read()
        if (offset, size) == (0x140, 4) and self.controller_reset and self.reset_requested:
            self.reset_poll_reads += 1
            if self.reset_busy_reads_left:
                self.reset_busy_reads_left -= 1
                return 2
            return self.command_vendor_bits
        if offset == 0x170 and size == 4 and self.phy_registers is not None and self.viewport_word is not None:
            self.viewport_reads += 1
            return self.viewport_word
        raise UnsupportedRegister(f'Unknown USB startup read {offset:#x}/{size}')

    def state(self):
        return dict(write_count=self.write_count, writes=self.writes,
                    usb_execution_modeled=False, phy_effects_modeled=False,
                    readback_modeled=False, readback_scope='startup word +0x184 only',
                    phy_a68=dict(preserved_bits_hypothesis=self.phy_a68_bits,
                                 word=self.phy_a68_word, reads=self.phy_a68_reads,
                                 writes=self.phy_a68_writes, upper_bits_discarded=True,
                                 control_word_readback_modeled=self.phy_a68_bits is not None),
                    phy_registers_hypothesis=self.phy_register_seeds,
                    phy_register_values=self.phy_registers,
                    viewport_events=self.viewport_events, viewport_reads=self.viewport_reads,
                    phy_command_completion_immediate_assumed=self.phy_registers is not None,
                    phy_register_writes_modeled=self.function_control is not None or self.phy_vendor_writes,
                    phy_function_control=self.function_control.state() if self.function_control else None,
                    phy_interface_control=self.interface_control.state() if self.interface_control else None,
                    lpm_command=dict(enabled=self.lpm_command_bits, vendor_bits=self.command_vendor_bits, setbits=self.command_setbits, stp_or_async_interrupt_effects_modeled=False),
                    phy_register_write_scope='Function Control aliases 0x04..0x06' + (', seeded vendor 0x30..0x3F plain writes' if self.phy_vendor_writes else ' only'),
                    phy_vendor_writes=self.phy_vendor_history,
                    otgsc=self.otgsc.state() if self.otgsc else None,
                    interrupt_mask=self.interrupt_mask.state() if self.interrupt_mask else None,
                    capability_header=dict(caplength_byte_hypothesis=self.caplength_byte,
                        reads=self.caplength_reads, hciversion_halfword_hypothesis=self.hciversion_halfword,
                        hciversion_reads=self.hciversion_reads, hcsparams_word_hypothesis=self.hcsparams_word,
                        hcsparams_reads=self.hcsparams_reads,
                        hcsparams_port_count=None if self.hcsparams_word is None else self.hcsparams_word & 15,
                        other_capability_registers_modeled=False),
                    hwdevice=dict(word_hypothesis=self.hwdevice_word, reads=self.hwdevice_reads,
                                  device_capable=None if self.hwdevice_word is None else bool(self.hwdevice_word & 1),
                                  device_endpoints=None if self.hwdevice_word is None else self.hwdevice_word >> 1),
                    mode_register=self.mode.state() if self.mode else None,
                    ahb_config=dict(initial_hypothesis={f'{k:#x}': v for k, v in self.ahb_initial.items()},
                                    words={f'{k:#x}': v for k, v in self.ahb_words.items()},
                                    writes=self.ahb_writes, bus_effects_modeled=False),
                    portsc=dict(control_fields_modeled=self.portsc_controls,
                                control_word=self.portsc_control_word,
                                masked_reads=self.portsc_masked_reads,
                                port_status_bits_modeled=self.portsc_status is not None,
                                controller_reset_preserves_controls_assumed=self.portsc_controls,
                                status_bits_hypothesis=self.portsc_status,
                                full_reads=self.portsc_full_reads,
                                status_transitions_modeled=False),
                    controller_reset=dict(ack_modeled=self.controller_reset,
                        requests=self.reset_write_count, poll_reads=self.reset_poll_reads,
                        busy_reads_left=self.reset_busy_reads_left,
                        timing_hypothesis='one busy poll then completion',
                        register_reset_effects_modeled=False, external_phy_reset_modeled=False))


class QDSPControl:
    """Write-only QDSP control words at 0x70C00000 (virtual 0xFAA00000).

    qdsp_fw_ctrl_func (0x0023EF7C) writes 1/0 to +0 around qdspdown_download_image;
    qdsp_post_download_actions writes 0x3FB to +0x10. Meaning not established;
    optional image-0 startup acknowledgement is an abstract shared-memory service;
    DSP instructions, module commands, MMIO reads and interrupts are not modeled.
    """
    base = 0x70C00000
    size = 0x1000
    offsets = (0x00, 0x10)

    BOOT_READY_ADDRESS = 0x7020402C

    def __init__(self, boot_handshake=False):
        self.words = {}
        self.writes = []
        self.write_count = 0
        self.boot_handshake = boot_handshake
        self.boot_pending = False
        self.reset_seen = False
        self.boot_configured = False
        self.boot_memory = None
        self.boot_profile = None
        self.boot_events = []
        self.arm_control_writes = []

    def write_arm_control(self, offset, size, value, pc):
        # Original 0x00C030C4 helper copies RAM shadows to these ARM-side words.
        # Register identity and hardware side effects remain unknown.
        # voc_state_disable_clocks (0x008E501C) ORs 0x1001 into the same context+0x2BC shadow.
        sites = {0xA38: (0x00C030EA, 0x008E503E), 0xA3C: (0x00C0310C,)}
        if (not self.boot_handshake or size != 4 or offset not in sites
                or pc not in sites[offset] or not 0 <= value <= 0xFFFFFFFF):
            raise UnsupportedRegister(f'Unsupported QDSP ARM control write {offset:#x}/{size} at {pc:#x}')
        if len(self.arm_control_writes) < 64:
            self.arm_control_writes.append(dict(offset=offset, value=value, pc=pc))

    def write(self, offset, size, value):
        if size != 4 or offset not in self.offsets:
            raise UnsupportedRegister(f'Unknown QDSP control write {offset:#x}/{size}')
        if self.boot_handshake:
            if offset == 0:
                if value == 1:
                    self.reset_seen = True
                    self.boot_configured = False
                    self.boot_pending = False
                elif value == 0:
                    if not self.reset_seen or not self.boot_configured:
                        raise UnsupportedRegister('QDSP boot release without captured reset/config sequence')
                    self.boot_pending = True
                    self.reset_seen = False
                else:
                    raise UnsupportedRegister(f'Unsupported QDSP boot control {value:#x}')
            else:
                if value != 0x3FB or not self.reset_seen:
                    raise UnsupportedRegister(f'Unsupported QDSP boot configuration {value:#x} or sequence')
                self.boot_configured = True
        self.words[offset] = value
        self.write_count += 1
        if len(self.writes) < 256:
            self.writes.append((offset, value))

    def read(self, offset, size):
        raise UnsupportedRegister(f'Unknown QDSP control read {offset:#x}/{size}')

    def service_boot(self):
        if not self.boot_pending:
            return
        if self.boot_memory is None or self.boot_profile is None:
            raise UnsupportedRegister('QDSP boot model requires explicit guest memory/profile bindings')
        profile = self.boot_profile()
        if profile['image'] != 0 or profile['physical'] != self.BOOT_READY_ADDRESS:
            raise UnsupportedRegister(f'Unsupported QDSP boot profile {profile}')
        read, write = self.boot_memory
        raw = read(self.BOOT_READY_ADDRESS, 2)
        if len(raw) != 2:
            raise UnsupportedRegister('Incomplete QDSP boot-ready word')
        before = int.from_bytes(raw, 'little')
        if before not in (0xFFFF, 0):
            raise UnsupportedRegister(f'Unknown QDSP boot-ready request {before:#x}')
        if before == 0xFFFF:
            write(self.BOOT_READY_ADDRESS, b'\0\0')
        self.boot_pending = False
        if len(self.boot_events) < 64:
            self.boot_events.append(dict(profile, before=before, after=0,
                                         already_ready=before == 0))

    def state(self):
        return dict(words=self.words, writes=self.writes, write_count=self.write_count,
                    dsp_execution_modeled=False, boot_handshake_modeled=self.boot_handshake,
                    boot_pending=self.boot_pending, boot_events=self.boot_events,
                    module_commands_modeled=False, boot_completion_immediate_assumed=self.boot_handshake,
                    **(dict(arm_control_writes=self.arm_control_writes,
                            arm_control_effects_modeled=False) if self.boot_handshake else {}))


class MDSPControl:
    """Modem DSP control word at 0x91C00000 (virtual 0xFC900000), offset 0 only.

    mdsp_fw_ctrl_func (0x01B819D0) writes 3 before an image download
    (mdsp_pre_download_actions) and 2 from mdsp_start_image. The DSP banks
    0x91000000..0x91BFFFFF are plain guest RAM (profile ram_regions).
    Optional abstract start acknowledgement: after 3 then 2, the halfword
    0x91200024 (virtual 0xFBF00024) that mdsp_download_dsp_image tests 500 ms
    after the start becomes ack_value.

    Word +8 is written with bit 31 plus a line bit from the image table
    (mdsp_start_modules_on_dsp: 0x80020000) right after the ARM sets the
    mailbox flag halfword 0x912000B4; read as an ARM-to-DSP interrupt. With
    mailbox_ack the DSP is assumed to take the command at once and clear that
    flag; results the DSP would return and DSP-to-ARM interrupts are not modeled.
    """
    base = 0x91C00000
    size = 0x1000
    READY_ADDRESS = 0x91200024
    MAILBOX_FLAG = 0x912000B4
    HOLD, RUN = 3, 2
    INTERRUPT = 0x08
    INTERRUPT_STROBE = 0x80000000
    # mdsp_start_modules_on_dsp writes the requested module mask here (virtual 0xFC10035C);
    # mdsp_master_controller_isr (0x01B81F62) compares 0x91400384 (virtual 0xFC100384) with it.
    MODULE_REQUEST, MODULE_ENABLED = 0x9140035C, 0x91400384
    # tramp 0x29 (mdsp_register_dsp_services_isrs) -> HAL 0x28 -> PIC vector 15 (bank 0, bit 15)
    PIC_VECTOR = 15
    # gl1_hw_mdsp_init (0x00EF6C40) polls the low byte of this DSP-bank halfword (virtual
    # 0xFBF033F8, entry +0x14C of the table at [0x059859BC]) after the GSM download; the
    # mask gl1 enables there is 0x20. Only gl1_hw_mdsp_init reads the entry.
    GSM_READY, GSM_MODULE = 0x912033F8, 0x20
    # l1m_init_mdsp_and_rf (0x01BE7F54) polls the low byte of virtual 0xFBD00BBC after enabling
    # module 0x40 (1000 x 100 us, then ERROR_FATAL wl1m.c 5478 "ReadyForCmds failure").
    WCDMA_READY, WCDMA_MODULE = 0x91000BBC, 0x40

    def __init__(self, ack_value=None, mailbox_ack=False, module_ack=False, gsm_ready_value=None,
                 wcdma_ready_value=None, sync_done=False, sync_status_ok=False, search_done=False):
        if sync_done and not module_ack:
            raise ValueError('mDSP sync-command completion needs the module/interrupt model')
        if (sync_status_ok or search_done) and not sync_done:
            raise ValueError('mDSP sync status / search completion need sync-command completion')
        self.sync_status_ok = sync_status_ok
        self.search_done = search_done
        self.search_requests = []   # queues (1 lpq, 2 hpq) waiting for the caller to time them
        self.search_completions = []
        self.sync_done = sync_done
        self.sync_pending = False
        self.sync_done_events = []
        if ack_value is not None and not 1 <= ack_value <= 0xFFFF:
            raise ValueError('mDSP start acknowledgement must be a non-zero halfword')
        if module_ack and not mailbox_ack:
            raise ValueError('mDSP module acknowledgement needs the mailbox model')
        if gsm_ready_value is not None and (not module_ack or not gsm_ready_value & 0xFF
                                            or gsm_ready_value > 0xFFFF):
            raise ValueError('mDSP GSM ready value needs the module model and a halfword with a non-zero low byte')
        if wcdma_ready_value is not None and (not module_ack or not wcdma_ready_value & 0xFF
                                              or wcdma_ready_value > 0xFFFF):
            raise ValueError('mDSP WCDMA ready value needs the module model and a halfword with a non-zero low byte')
        self.wcdma_ready_value = wcdma_ready_value
        self.wcdma_ready_events = 0
        self.gsm_ready_value = gsm_ready_value
        self.gsm_ready_events = 0
        self.module_ack = module_ack
        self.irq_pending = False
        self.irqs = 0
        self.module_events = []
        self.ack_value = ack_value
        self.mailbox_ack = mailbox_ack
        self.interrupt_writes = []
        self.sync_commands = 0
        self.mailbox_pending = False
        self.memory_read = None
        self.mailbox_events = []
        self.word = None
        self.writes = []
        self.write_count = 0
        self.held = False
        self.start_pending = False
        self.memory_write = None
        self.start_events = []

    SYNC_COMMAND = 0x04  # mdsp_sync_deliver_dsp_cmd (0x027ECB52) stores 1 after placing a command

    def write(self, offset, size, value):
        if (offset, size, value) == (self.SYNC_COMMAND, 4, 1) and self.mailbox_ack:
            self.sync_commands += 1  # ARM-to-DSP signal; completion only with sync_done
            self.sync_pending = self.sync_done
            return
        if (offset, size) == (self.INTERRUPT, 4) and self.mailbox_ack and value & 0xFFFF == 0:
            if len(self.interrupt_writes) < 256:
                self.interrupt_writes.append(value)
            self.mailbox_pending = bool(value & self.INTERRUPT_STROBE)
            return
        if (offset, size) != (0, 4) or value not in (self.HOLD, self.RUN):
            raise UnsupportedRegister(f'Unsupported mDSP control write {offset:#x}/{size} = {value:#x}')
        if value == self.HOLD:
            self.held = True
        elif self.held:
            self.held = False
            self.start_pending = self.ack_value is not None
        self.word = value
        self.write_count += 1
        if len(self.writes) < 256:
            self.writes.append(value)

    def read(self, offset, size):
        raise UnsupportedRegister(f'Unknown mDSP control read {offset:#x}/{size}')

    def service_start(self):
        if not self.start_pending:
            return
        if self.memory_write is None:
            raise UnsupportedRegister('mDSP start acknowledgement needs a guest memory binding')
        self.memory_write(self.READY_ADDRESS, self.ack_value.to_bytes(2, 'little'))
        self.start_pending = False
        if len(self.start_events) < 64:
            self.start_events.append(dict(address=self.READY_ADDRESS, value=self.ack_value))

    def service_mailbox(self):
        if not self.mailbox_pending:
            return
        if self.memory_read is None or self.memory_write is None:
            raise UnsupportedRegister('mDSP mailbox model needs guest memory bindings')
        before = int.from_bytes(self.memory_read(self.MAILBOX_FLAG, 2), 'little')
        # 1: mdsp_start_modules_on_dsp; 4: mdsp_clocks_disable (0x01B824EE) before the clocks
        # go off, 5: mdsp_clocks_enable (0x01B82092) after they are back; 4 and 5 are polled
        # for up to 1000 ms.
        if before not in (0, 1, 4, 5):
            raise UnsupportedRegister(f'Unknown mDSP mailbox flag {before:#x}')
        if before:
            self.memory_write(self.MAILBOX_FLAG, b'\0\0')
        if before == 1 and self.module_ack:
            mask = self.memory_read(self.MODULE_REQUEST, 4)
            self.memory_write(self.MODULE_ENABLED, mask)
            self.irq_pending = True
            if self.gsm_ready_value is not None and int.from_bytes(mask, 'little') & self.GSM_MODULE:
                self.memory_write(self.GSM_READY, self.gsm_ready_value.to_bytes(2, 'little'))
                self.gsm_ready_events += 1
            if self.wcdma_ready_value is not None and int.from_bytes(mask, 'little') & self.WCDMA_MODULE:
                self.memory_write(self.WCDMA_READY, self.wcdma_ready_value.to_bytes(2, 'little'))
                self.wcdma_ready_events += 1
            if len(self.module_events) < 256:
                self.module_events.append(dict(mask=int.from_bytes(mask, 'little')))
        self.mailbox_pending = False
        if len(self.mailbox_events) < 256:
            self.mailbox_events.append(dict(interrupt=self.interrupt_writes[-1] if self.interrupt_writes else None,
                                            flag_before=before))

    # mdsp_wcdma_l1_event_isr_handler (0x027ED5FE, registered by l1m_init_mdsp_and_rf as
    # mdsp_register_isr(2, handler, 0), i.e. app 2, DSP-to-ARM line 0) tests event 0 at the
    # halfword whose DSP-virtual address is entry +0x10C of the table at [0x059859BC]; event 0's
    # callback is mdsp_sync_cmd_done_isr (0x027ECB98, mdsp_sync_init).
    SHARED_TABLE = 0x059859BC
    SYNC_EVENT_ENTRY = 0x10C
    DSP_VIRTUAL_OFFSET = 0x6AD00000  # 0xFBD00000 -> 0x91000000, 0xFBF0.. -> 0x9120.., 0xFC10.. -> 0x9140..
    DSP_VIRTUAL_RANGE = (0xFBD00000, 0xFC900000)

    def dsp_physical(self, virtual):
        low, high = self.DSP_VIRTUAL_RANGE
        if not low <= virtual < high:
            raise UnsupportedRegister(f'mDSP shared pointer {virtual:#x} outside the DSP bank window')
        return virtual - self.DSP_VIRTUAL_OFFSET

    def service_sync(self):
        if not self.sync_pending:
            return
        if self.memory_read is None or self.memory_write is None:
            raise UnsupportedRegister('mDSP sync completion needs guest memory bindings')
        table = int.from_bytes(self.memory_read(self.SHARED_TABLE, 4), 'little')
        pointer = int.from_bytes(self.memory_read(table + self.SYNC_EVENT_ENTRY, 4), 'little')
        address = self.dsp_physical(pointer)
        command = parameter = None
        if self.sync_status_ok or self.search_done:
            status = self.dsp_physical(int.from_bytes(self.memory_read(table + self.SYNC_STATUS_ENTRY, 4), 'little'))
            command = int.from_bytes(self.memory_read(status, 2), 'little')
            parameter = int.from_bytes(self.memory_read(status + 2, 2), 'little')
        if self.search_done and command in self.SEARCH_COMMANDS:
            if parameter not in self.SEARCH_EVENT_ENTRIES:
                raise UnsupportedRegister(f'mDSP search command {command} with unknown queue {parameter}')
            self.search_requests.append(parameter)
        if self.sync_status_ok:
            self.memory_write(status, bytes(2))
        self.memory_write(address, (1).to_bytes(2, 'little'))
        self.irq_pending = True
        self.sync_pending = False
        if len(self.sync_done_events) < 256:
            self.sync_done_events.append(dict(command=self.sync_commands, flag=address, code=command,
                                              parameter=parameter))

    # mdsp_sync_deliver_dsp_cmd copies the command code to the halfword at entry +0x460 and the
    # parameters after it; mdsp_sync_cmd_done_isr hands that halfword to the command's callback.
    # srch_hpq_cmd_post_cb (0x01F10F00) resends the search unless it is 0.
    SYNC_STATUS_ENTRY = 0x460
    # mdsp_sync_send_srch_cmd stores codes 1..5 (by search type); its first parameter is the queue
    # srch_resend_srch_cmd passes: 1 = lpq, 2 = hpq. search_init registers srch_lpq_isr as WCDMA
    # L1 event 1 (flag entry +0x114) and srch_hpq_isr as event 2 (entry +0x110).
    SEARCH_COMMANDS = (1, 2, 3, 4, 5)
    SEARCH_EVENT_ENTRIES = {1: 0x114, 2: 0x110}

    def complete_search(self, queue):
        if self.memory_read is None or self.memory_write is None:
            raise UnsupportedRegister('mDSP search completion needs guest memory bindings')
        table = int.from_bytes(self.memory_read(self.SHARED_TABLE, 4), 'little')
        pointer = int.from_bytes(self.memory_read(table + self.SEARCH_EVENT_ENTRIES[queue], 4), 'little')
        address = self.dsp_physical(pointer)
        self.memory_write(address, (1).to_bytes(2, 'little'))
        self.irq_pending = True
        if len(self.search_completions) < 256:
            self.search_completions.append(dict(queue=queue, flag=address))

    def state(self):
        return dict(word=self.word, writes=self.writes, write_count=self.write_count,
                    start_ack_hypothesis=self.ack_value, start_events=self.start_events,
                    mailbox_ack_hypothesis=self.mailbox_ack, interrupt_writes=self.interrupt_writes,
                    mailbox_events=self.mailbox_events, sync_command_signals=self.sync_commands,
                    sync_command_completion_modeled=self.sync_done, sync_done_events=self.sync_done_events,
                    sync_status_ok_hypothesis=self.sync_status_ok, search_done_hypothesis=self.search_done,
                    search_completions=self.search_completions,
                    module_ack_hypothesis=self.module_ack, module_events=self.module_events,
                    irqs_delivered=self.irqs, gsm_ready_hypothesis=self.gsm_ready_value,
                    gsm_ready_writes=self.gsm_ready_events, wcdma_ready_hypothesis=self.wcdma_ready_value,
                    wcdma_ready_writes=self.wcdma_ready_events, pic_vector=self.PIC_VECTOR if self.module_ack else None,
                    dsp_execution_modeled=False, dsp_results_modeled=False,
                    dsp_to_arm_interrupts_modeled=self.module_ack)


class I2CMasterWrites:
    """Passive log of WRITE_DATA words (0x80000A44) of the hardware I2C master.

    Bit layout inferred from Qualcomm i2c-msm: bits 0..7 byte, bit 8 address byte,
    bit 9 last byte. No slave answers, ACK timing or read data are modeled here.
    """
    OFFSET = 0xA44
    ADDRESS_BYTE, LAST_BYTE = 0x100, 0x200

    def __init__(self):
        self.transactions = []
        self.current = None
        self.writes = 0
        self.dropped = 0

    def write(self, size, value):
        if size != 4 or value & ~0x3FF:
            raise UnsupportedRegister(f'Unsupported I2C WRITE_DATA {value:#x}/{size}')
        self.writes += 1
        byte = value & 0xFF
        if value & self.ADDRESS_BYTE:
            if self.current is not None:
                self.current['restarts'].append(len(self.current['bytes']))
            else:
                self.current = dict(address=byte >> 1, bytes=[], restarts=[], first_write=self.writes)
            self.current['bytes'].append(byte)
        elif self.current is None:
            raise UnsupportedRegister(f'I2C data byte {byte:#x} without an address byte')
        else:
            self.current['bytes'].append(byte)
        if value & self.LAST_BYTE:
            if len(self.transactions) < 128:
                self.transactions.append(self.current)
            else:
                self.dropped += 1
            self.current = None

    def state(self):
        return dict(writes=self.writes, transactions=self.transactions, open_transaction=self.current,
                    dropped_transactions=self.dropped, slave_responses_modeled=False)


class I2CControllerRegisters:
    """Two halfword control latches observed in i2c_init; no bus traffic or status."""
    base, size = 0x30030000, 0x1000
    offsets = (8, 0xA)

    def __init__(self, initial=None):
        initial = {} if initial is None else dict(initial)
        if any(a not in self.offsets or not 0 <= v <= 0xFFFF for a, v in initial.items()):
            raise ValueError('I2C control words require offsets 8/0xA and 16-bit values')
        self.initial = initial
        self.values = dict(initial)
        self.reads = self.writes = 0
        self.history = []

    def read(self, offset, size):
        if size != 2 or offset not in self.values:
            raise UnsupportedRegister(f'Unknown I2C control read {offset:#x}/{size}; use --i2c-control-word explicitly')
        self.reads += 1
        return self.values[offset]

    def write(self, offset, size, value):
        if size != 2 or offset not in self.offsets or not 0 <= value <= 0xFFFF:
            raise UnsupportedRegister(f'Unknown I2C control write {offset:#x}/{size}')
        self.values[offset] = value
        self.writes += 1
        if len(self.history) < 64:
            self.history.append(dict(offset=offset, value=value))

    def state(self):
        return dict(initial_word_hypotheses=self.initial, registers=self.values,
                    reads=self.reads, writes=self.writes, write_history=self.history,
                    bus_transfers_modeled=False, hardware_effects_modeled=False)


class ClockResetControl:
    """0x80000008/0x8000000C latch inferred from paired bit-set/clear operations; no reset effects."""
    def __init__(self, initial_word=None, address=0x80000008, option='--clock-reset-word'):
        if initial_word is not None and not 0 <= initial_word <= 0xFFFFFFFF:
            raise ValueError('Clock reset initial word must fit 32 bits')
        self.address, self.option = address, option
        self.initial_word = self.value = initial_word
        self.reads = self.writes = 0
        self.history = []

    def read(self, size):
        if size != 4 or self.value is None:
            raise UnsupportedRegister(f'Unknown clock reset word {self.address:#x}; use {self.option} explicitly')
        self.reads += 1
        return self.value

    def write(self, size, value):
        if size != 4 or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister('Unsupported clock reset write')
        self.value = value
        self.writes += 1
        if len(self.history) < 64:
            self.history.append(value)

    def state(self):
        return dict(initial_word_hypothesis=self.initial_word, value=self.value,
                    reads=self.reads, writes=self.writes, write_history=self.history,
                    physical_reset_effects_modeled=False)


def pic_source_location(source):
    """S0189128 0xF0012FF8 splits sources after 24 (25 + 26), not 32."""
    if not isinstance(source, int) or not 0 <= source <= 50:
        raise ValueError('PIC source must be in 0..50')
    return (0, source) if source <= 24 else (1, source - 25)


class PICSinglePendingSource:
    """One explicitly requested source; no physical timer or priority arbitration."""
    def __init__(self, enable):
        self.enable = enable
        self.pending = self.active = None
        self.acknowledged = False
        self.requests = self.source_reads = self.completion_reads = self.diagnostic_reads = 0
        self.empty_stack_reads = 0
        self.history = []

    def request(self, source):
        pic_source_location(source)
        if self.pending is not None or self.active is not None:
            raise UnsupportedRegister('PIC already has a pending or active source')
        self.pending = source
        self.requests += 1

    def asserted(self):
        if self.pending is None:
            return False
        bank, bit = pic_source_location(self.pending)
        return bool(self.enable[bank] & (1 << bit))

    def read_source(self, size):
        if size != 4 or self.active is not None or not self.asserted():
            raise UnsupportedRegister('Unknown PIC source; no enabled single pending request')
        self.active = self.pending
        self.acknowledged = False
        self.source_reads += 1
        return self.active  # only low six bits consumed at verified 0xF00130D4

    def acknowledge(self, bank, mask):
        if self.active is None:
            return
        source_bank, bit = pic_source_location(self.active)
        if bank == source_bank and mask & (1 << bit):
            self.pending = None
            self.acknowledged = True
            if len(self.history) < 64:
                self.history.append(dict(source=self.active, bank=bank, mask=mask))

    def drained_requests(self):
        # A newer request may already be pending (not yet taken) while the previous one is finished.
        return self.requests - (1 if self.pending is not None else 0)

    def read_diagnostic_word(self, size):
        if size != 4 or not self.requests or (self.active is None and self.completion_reads < self.drained_requests()):
            raise UnsupportedRegister('Unknown PIC diagnostic word without an active or drained known request')
        self.diagnostic_reads += 1
        return 0  # representative only for guarded tramp trace-buffer stores

    def read_empty_stack(self, size):
        if (size != 4 or not self.requests or self.active is not None
                or self.completion_reads != self.drained_requests()):
            raise UnsupportedRegister('PIC stack is not a known drained single-source stack')
        self.empty_stack_reads += 1
        return 0

    def read_next_pending(self, size):
        if size != 4 or self.active is None or not self.acknowledged:
            raise UnsupportedRegister('Unknown PIC next-pending read without acknowledged source')
        self.active = None
        self.acknowledged = False
        self.completion_reads += 1
        return 0x3F  # HAL_pic_VectorToInterrupt explicitly handles this no-vector sentinel

    def state(self):
        return dict(pending_source=self.pending, active_source=self.active,
                    requests=self.requests, source_reads=self.source_reads,
                    completion_reads=self.completion_reads, next_pending_reads=self.completion_reads,
                    empty_vector=0x3F, acknowledgements=self.history,
                    diagnostic_reads=self.diagnostic_reads, diagnostic_values_known=False,
                    empty_stack_reads=self.empty_stack_reads, nested_stack_encoding_known=False,
                    bank_source_counts=[25, 26], physical_timer_modeled=False,
                    multiple_source_arbitration_modeled=False, upper_source_bits_known=False)


class EarlyInterruptRegisters:
    """SURF interrupt setup window; no IRQ delivery and no invented read status.

    Guest 0xF0012F70 writes priority/config slot 28 at 0x4B0 + 28*4.
    Guest 0xF00131B4 writes two enable masks at 0x430/434.
    Guest 0xF0013020 writes single-bit acknowledgements at 0x400/404.
    The precise silicon register names remain hypotheses.
    """
    base = 0x80000000
    size = 0x1000
    # Full ROM/RAM-sourced writes in clk_regime_init 0x018103B4..0x01810480.
    clock_parameter_offsets = (0x10, 0xA4, 0xA8, 0xAC, 0xB0, 0xB4, 0xB8, 0xBC,
                               0xC0, 0xC4, 0xC8, 0xCC, 0xD0, 0xD4, 0xD8,
                               0xDC, 0xE0, 0xEC, 0xF0, 0xF4, 0xF8, 0xFC,
                               0x100, 0x114, 0x144, 0x148, 0x14C, 0x150, 0x228)
    # Write-only words stored from AMSS RAM shadows; no guest read observed.
    shadow_write_offsets = (0x260,)

    # Bank IN words from the S0189128 GPIO bank table 0x02C9A5C4 ([OUT, IN, OE] per bank).
    gpio_in_banks = {0x934: 0, 0x938: 1, 0x93C: 4, 0x940: 5}

    def __init__(self, timer_setup=False, gpio_setup=False, gpio_drive_reset=None, clock_misc_reset=None, clock_boot_bits=None, pll_initial_mode=None, mclk_initial_word=None, mclk_divider_bits=None, clock_inversion_word=None, clock_a00_bit0=None, pic_control_bits=None, pic_trigger_word=None, adie_a04_bits=None, clock_reset_word=None, hw_revision_word=None, mddi_registers=None, mddi_client_registers=None, gpio_input_bits=None, mdp_registers=None, mdp_debug_bus=None, flash_type_bit0=None, nand_controller=False, nand_select_word=None, i2c_status_word=None, clock_reset_c_word=None, i2c_tsc2007_result=None):
        if gpio_drive_reset is not None and not gpio_setup:
            raise ValueError('GPIO drive reset hypothesis requires GPIO setup')
        self.config = {}
        self.enable = [0, 0]
        self.single_pending = PICSinglePendingSource(self.enable)
        self.acknowledged = [0, 0]
        self.timer_setup = timer_setup
        self.timer_control = None
        self.gpio = GPIOConfigPort() if gpio_setup else None
        self.gpio_latches = {}
        if gpio_input_bits is not None and not gpio_setup:
            raise ValueError('GPIO input hypothesis requires GPIO setup')
        for bank, bits in (gpio_input_bits or {}).items():
            known = set(self.gpio_in_banks.values()) | set(SecondaryGPIORegisters.banks) | {6}
            if bank not in known or not 0 <= bits <= 0xFFFFFFFF:
                raise ValueError(f'Unsupported GPIO input hypothesis {bank}={bits:#x}')
        # External pin levels for bits configured as inputs (OE bit clear); explicit hypothesis.
        # Banks 2/3 live in the secondary window and are handled by SecondaryGPIORegisters.
        self.gpio_input_bits = {b: v for b, v in (gpio_input_bits or {}).items()
                                if b in self.gpio_in_banks.values()}
        self.led_i2c_trace = I2CTrace() if 5 in self.gpio_input_bits else None
        if mdp_debug_bus is not None and mdp_registers is None:
            raise ValueError('MDP debug bus hypotheses require the MDP window')
        self.mdp = MDPRegisters(mdp_registers, mdp_debug_bus) if mdp_registers is not None else None
        if flash_type_bit0 not in (None, 0, 1):
            raise ValueError('Flash type hypothesis must be bit 0 or 1')
        # 0x80000274 bit 0, read by flash_msm_get_device_type: 1 -> NAND probe, 0 -> no device.
        self.flash_type_bit0 = flash_type_bit0
        self.flash_type_reads = 0
        if i2c_status_word is not None and not 0 <= i2c_status_word <= 0xFFFF:
            raise ValueError('I2C status hypothesis must be a 16-bit value')
        # 0x80000A4C: STATUS of the hardware I2C master (base 0xA44, layout as Qualcomm i2c-msm:
        # bit 0 WR_BUF_FULL, bit 1 RD_BUF_FULL, bits 2..7 errors, bit 8 BUS_ACTIVE). Constant hypothesis.
        self.i2c_status_word = i2c_status_word
        self.i2c_status_reads = 0
        self.i2c_writes = I2CMasterWrites() if i2c_status_word is not None else None
        if i2c_tsc2007_result is not None and (i2c_status_word is None or i2c_status_word & 0x2):
            raise ValueError('TSC2007 slave needs a constant I2C status seed without RD_BUF_FULL')
        from .i2c_slaves import I2CSlaveBus, TSC2007
        self.i2c_slaves = I2CSlaveBus([TSC2007(i2c_tsc2007_result)]) if i2c_tsc2007_result is not None else None
        self.nand_status = NANDStatus() if nand_controller else None
        if nand_select_word is not None and not nand_controller:
            raise ValueError('NAND select word hypothesis requires the NAND controller model')
        self.nand_select = NANDSelectRegister(nand_select_word, self.nand_status) if nand_select_word is not None else None
        self.gpio_in_reads = []
        self.gpio_in_read_count = 0
        self.gpio_drive = GPIODriveStrength(gpio_drive_reset) if gpio_setup else None
        self.misc_clock = MiscClockControl(clock_misc_reset)
        self.clock_latches = {}
        self.clock_boot = ClockBootControl(clock_boot_bits)
        self.pll = PLLRegisters(pll_initial_mode)
        self.mclk = MCLKRegisters(mclk_initial_word, mclk_divider_bits)
        self.clock_inversion = ClockInversionRegisters(clock_inversion_word)
        self.pause_writes = self.pause_units = 0
        self.pause_last = None
        self.sbi_completion = None  # wired by the probe to the SBI controller
        if hw_revision_word is not None and not 0 <= hw_revision_word <= 0xFFFFFFFF:
            raise ValueError('Hardware revision word must be 32-bit')
        # 0x80000A40: read-only chip ID read by hw_msm_version/hw_partnum_version/hw_version_int.
        self.hw_revision_word = hw_revision_word
        if mddi_client_registers is not None and mddi_registers is None:
            raise ValueError('MDDI client register hypotheses require the MDDI host model')
        self.mddi_host = MDDIHostRegisters(mddi_registers, mddi_client_registers) if mddi_registers is not None else None
        self.hw_revision_reads = 0
        self.shadow_writes = {}
        if clock_a00_bit0 not in (None, 0, 1):
            raise ValueError('Clock status 0xA00 hypothesis is a single bit')
        self.clock_a00_bit0 = clock_a00_bit0
        self.adie = AdieControl(adie_a04_bits)
        self.clock_reset = ClockResetControl(clock_reset_word)
        # 0x8000000C: second reset word, field read-modify-write in clk_regime_msm_reset_assert/deassert.
        self.clock_reset_c = (ClockResetControl(clock_reset_c_word, 0x8000000C, '--clock-reset-c-word')
                              if clock_reset_c_word is not None else None)
        self.i2c_clock_writes = 0
        self.i2c_clock_history = []
        self.clock_a00_reads = 0
        self.pic_control = PICControlRegister(pic_control_bits)
        self.pic_trigger = PICTriggerRegisters(pic_trigger_word)
        self.pic_groups = PICGroupRegisters()
        self.gpio_interrupt = GPIOInterruptRegisters() if gpio_setup else None

    def write(self, offset, size, value):
        if self.mdp and offset in MDPRegisters.window:
            return self.mdp.write(offset, size, value)
        if self.nand_select and offset == NANDSelectRegister.OFFSET:
            return self.nand_select.write(size, value)
        if size != 4 or offset % 4:
            raise UnsupportedRegister(f'Unsupported interrupt write {offset:#x}/{size}')
        if self.mddi_host and offset in MDDIHostRegisters.window:
            return self.mddi_host.write(offset, size, value)
        if self.i2c_writes and offset == I2CMasterWrites.OFFSET:
            self.i2c_writes.write(size, value)
            if self.i2c_slaves:
                self.i2c_slaves.on_write(value)
            return
        if offset == 0xA48 and 0 <= value <= 0xFFFFFFFF:
            # i2c_setup_path 0x01830AB0: full clock-field write at 0x01830C52.
            # No readback, bus traffic, attached slaves or timing effects modeled.
            self.i2c_clock_writes += 1
            if len(self.i2c_clock_history) < 64:
                self.i2c_clock_history.append(value)
            return
        if offset == 8:
            return self.clock_reset.write(size, value)
        if offset == 0xC and self.clock_reset_c:
            return self.clock_reset_c.write(size, value)
        if offset in (0xA04, 0xA34):
            return self.adie.write(offset, size, value)
        if self.gpio_interrupt and offset in self.gpio_interrupt.offsets:
            return self.gpio_interrupt.write(offset, size, value)
        if offset in self.pic_groups.offsets:
            if self.nand_status and offset == NANDStatus.CLEAR:
                self.nand_status.clear(value)
            return self.pic_groups.write(offset, size, value)
        if offset in self.pic_trigger.offsets:
            self.pic_trigger.write(offset, size, value)
            return
        if offset == 0x46C:
            self.pic_control.write(size, value)
            return
        elif offset in self.shadow_write_offsets and self.clock_boot.initial_bits is not None:
            last, count = self.shadow_writes.get(offset, (None, 0))
            self.shadow_writes[offset] = (value, count + 1)
            return
        if offset in self.clock_inversion.offsets:
            self.clock_inversion.write(offset, size, value)
        elif offset in self.mclk.offsets:
            self.mclk.write(offset, size, value)
        elif offset == 0x204 and size == 4 and value in (0, 1):
            # Guest 0x00212364 (clk_regime_uP_sleep): store 1 then 0, then a short NOP loop.
            # Read as a halt-until-interrupt pulse; execution simply continues (halt not modeled).
            self.__dict__['halt_pulses'] = self.__dict__.get('halt_pulses', 0) + value
            if value:
                self.__dict__['halt_request'] = True  # consumed by the optional halt skip
        elif offset == 0x220 and 0 < value <= 0xFFFFFFFF:
            self.pause_writes += 1
            self.pause_units += value
            self.pause_last = value
        elif offset in self.pll.offsets:
            self.pll.write(offset, size, value)
        elif offset in (0, 4, 0x158):
            self.clock_boot.write(offset, size, value)
        elif offset in self.clock_parameter_offsets:
            # Full writes in clk_regime_init; no generated status or frequency.
            self.clock_latches[offset] = value
        elif offset == 0x14:
            self.misc_clock.write(size, value)
        elif self.gpio_drive and offset in self.gpio_drive.masks:
            self.gpio_drive.write(offset, size, value)
        elif self.gpio and offset in (0x900, 0x904, 0x908, 0x90C, 0x910, 0x914, 0x918, 0x91C):
            self.gpio_latches[offset] = value
            if (self.led_i2c_trace and offset in (0x90C, 0x91C)
                    and 0x90C in self.gpio_latches and 0x91C in self.gpio_latches):
                enable = self.gpio_latches[0x91C]
                levels = ((self.gpio_latches[0x90C] & enable)
                          | (self.gpio_input_bits[5] & ~enable & 0xFFFFFFFF))
                self.led_i2c_trace.observe(levels & 0x80, levels & 0x100)
        elif offset in (0x920, 0x924) and self.gpio:
            self.gpio.write(offset-0x920, size, value)
        elif offset == 0xB34 and self.timer_setup and value == 2:
            # Guest 0xF0012ECC: disable/setup of probable kernel tick source.
            # No running counter, completion flags or IRQ are synthesized.
            self.timer_control = value
        elif 0x4B0 <= offset <= 0x578 and 0 <= value <= 7:
            self.config[offset] = value
        elif offset in (0x430, 0x434):
            self.enable[(offset-0x430)//4] = value
        elif offset in (0x400, 0x404):
            self.acknowledged[(offset-0x400)//4] |= value
            self.single_pending.acknowledge((offset-0x400)//4, value)
        else:
            raise UnsupportedRegister(f'Unknown interrupt write {offset:#x}')

    def read(self, offset, size, discarded_adie=False, empty_pic_stack=False, flash_type_read=False):
        if (offset, size) == (0x274, 4) and flash_type_read and self.flash_type_bit0 is not None:
            # Only bit 0 is used at the verified PC; other bits (boot code tests bit 2) are unknown.
            self.flash_type_reads += 1
            return self.flash_type_bit0
        if self.mdp and offset in MDPRegisters.window:
            return self.mdp.read(offset, size)
        if offset == 0x4A8 and empty_pic_stack:
            return self.single_pending.read_empty_stack(size)
        if offset in (0x4A4, 0x4A8):
            return self.single_pending.read_diagnostic_word(size)
        if offset == 0x49C:
            return self.single_pending.read_source(size)
        if offset == 0x4A0:
            return self.single_pending.read_next_pending(size)
        if offset == 8:
            return self.clock_reset.read(size)
        if offset == 0xC and self.clock_reset_c:
            return self.clock_reset_c.read(size)
        if self.mddi_host and offset in MDDIHostRegisters.window:
            return self.mddi_host.read(offset, size)
        if (offset, size) == (0xA4C, 4) and self.i2c_status_word is not None:
            self.i2c_status_reads += 1
            return self.i2c_status_word | (self.i2c_slaves.status_bits() if self.i2c_slaves else 0)
        if (offset, size) == (0xA50, 4) and self.i2c_slaves:
            return self.i2c_slaves.read_data()
        if (offset, size) == (0xA40, 4) and self.hw_revision_word is not None:
            self.hw_revision_reads += 1
            return self.hw_revision_word
        if (offset, size) == (0x494, 4) and self.sbi_completion is not None:
            return self.sbi_completion()
        if self.gpio_interrupt and offset in self.gpio_interrupt.offsets:
            return self.gpio_interrupt.read(offset, size)
        if offset in self.pic_groups.offsets:
            return self.pic_groups.read(offset, size)
        if self.nand_status and offset == NANDStatus.STATUS:
            return self.nand_status.read(size)
        if self.nand_select and offset == NANDSelectRegister.OFFSET:
            return self.nand_select.read(size)
        if offset in self.pic_trigger.offsets:
            return self.pic_trigger.read(offset, size)
        if offset == 0x46C:
            return self.pic_control.read(size)
        if offset in (0xA04, 0xA34):
            return self.adie.read(offset, size, discarded=discarded_adie)
        if (offset, size) == (0xA00, 4) and self.clock_a00_bit0 is not None:
            # Only bit 0 is consumed (LSLS #31; BMI); upper bits represented by zero.
            self.clock_a00_reads += 1
            return self.clock_a00_bit0
        if offset in self.clock_inversion.offsets:
            return self.clock_inversion.read(offset, size)
        if offset in self.mclk.offsets:
            return self.mclk.read(offset, size)
        if offset in self.pll.offsets:
            return self.pll.read(offset, size)
        if offset in (0, 4, 0x158):
            return self.clock_boot.read(offset, size)
        if size == 4 and offset in self.clock_latches:
            return self.clock_latches[offset]
        if offset == 0x14:
            return self.misc_clock.read(size)
        if self.gpio_drive and offset in self.gpio_drive.masks:
            return self.gpio_drive.read(offset, size)
        if self.gpio and size == 4 and offset in self.gpio_latches:
            return self.gpio_latches[offset]
        if self.gpio and size == 4 and offset in self.gpio_in_banks:
            return self.read_gpio_in(offset)
        if size == 4 and offset in (0x430, 0x434):
            return self.enable[(offset-0x430)//4]
        if (offset, size) == (self.RAW_STATUS_0, 4) and self.raw_status_from_model:
            self.raw_status_reads += 1
            source = self.single_pending.pending
            if source is None:
                return 0
            bank, bit = pic_source_location(source)
            return 1 << bit if bank == 0 else 0
        raise UnsupportedRegister(f'Unknown interrupt read {offset:#x}/{size}')

    def read_gpio_in(self, offset):
        bank = self.gpio_in_banks[offset]
        index = (offset - 0x934) // 4
        out, oe = 0x900 + 4*index, 0x910 + 4*index
        if bank not in self.gpio_input_bits:
            raise UnsupportedRegister(f'Unknown GPIO bank {bank} input {offset:#x}; use --gpio-input-bits')
        if out not in self.gpio_latches or oe not in self.gpio_latches:
            raise UnsupportedRegister(f'GPIO bank {bank} input read before OUT/OE were written')
        enable = self.gpio_latches[oe]
        value = (self.gpio_latches[out] & enable) | (self.gpio_input_bits[bank] & ~enable & 0xFFFFFFFF)
        if len(self.gpio_in_reads) < 256:
            self.gpio_in_reads.append(dict(bank=bank, output_enable=enable, value=value))
        self.gpio_in_read_count += 1
        return value

    # HAL_pic_IsPending (0x00E828B0): bank 0 record of the table at [0x046331D0] holds
    # 0x474 (status), 0x430 (enable); pending = status & source mask & enable.
    RAW_STATUS_0 = 0x474
    raw_status_from_model = False
    raw_status_reads = 0

    def state(self):
        result = dict(config=self.config, enable=self.enable, acknowledged=self.acknowledged,
                      irq_delivery=False, timer_control=self.timer_control)
        if self.raw_status_from_model:
            result['raw_status_0'] = dict(reads=self.raw_status_reads, modeled_sources_only=True)
        if self.gpio:
            if self.led_i2c_trace:
                result['led_i2c_trace'] = self.led_i2c_trace.state()
            result['gpio_config'] = dict(**self.gpio.state(), register_latches=self.gpio_latches)
            result['gpio_input'] = dict(input_bits_hypothesis=self.gpio_input_bits,
                                        reads=self.gpio_in_read_count,
                                        first_reads=self.gpio_in_reads,
                                        output_bits_read_back_from_latch=True)
            result['gpio_drive'] = self.gpio_drive.state()
        result['misc_clock'] = dict(**self.misc_clock.state(), register_latches=self.clock_latches)
        result['single_pending_source'] = self.single_pending.state()
        result['clock_boot'] = self.clock_boot.state()
        result['clock_reset_control'] = self.clock_reset.state()
        result['clock_reset_c'] = self.clock_reset_c.state() if self.clock_reset_c else None
        result['i2c_clock_control'] = dict(writes=self.i2c_clock_writes,
                                          write_history=self.i2c_clock_history,
                                          readback_modeled=False, hardware_effects_modeled=False)
        result['pll'] = self.pll.state()
        result['mclk'] = self.mclk.state()
        result['clock_inversion'] = self.clock_inversion.state()
        result['pic_trigger'] = self.pic_trigger.state()
        result['pic_groups'] = self.pic_groups.state()
        if self.gpio_interrupt:
            result['gpio_interrupt'] = self.gpio_interrupt.state()
        result['pic_control'] = self.pic_control.state()
        result['adie_control'] = self.adie.state()
        result['mddi_host'] = self.mddi_host.state() if self.mddi_host else None
        result['mdp'] = self.mdp.state() if self.mdp else None
        result['nand_status'] = self.nand_status.state() if self.nand_status else None
        result['nand_select'] = self.nand_select.state() if self.nand_select else None
        result['flash_type'] = dict(bit0_hypothesis=self.flash_type_bit0, reads=self.flash_type_reads,
                                    other_bits_known=False)
        result['i2c_status'] = dict(word_hypothesis=self.i2c_status_word, reads=self.i2c_status_reads,
                                    data_and_transfers_modeled=False)
        result['i2c_master_writes'] = self.i2c_writes.state() if self.i2c_writes else None
        result['i2c_slaves'] = self.i2c_slaves.state() if self.i2c_slaves else None
        result['hw_revision'] = dict(word_hypothesis=self.hw_revision_word, reads=self.hw_revision_reads,
                                     version=None if self.hw_revision_word is None else self.hw_revision_word >> 28,
                                     part_number=None if self.hw_revision_word is None else (self.hw_revision_word >> 12) & 0x1FFF,
                                     read_only=True)
        result['clock_status_a00'] = dict(bit0_hypothesis=self.clock_a00_bit0, reads=self.clock_a00_reads,
                                          upper_bits_known=False, writes_supported=False)
        result['shadow_writes'] = dict(registers={k: v[0] for k, v in self.shadow_writes.items()},
                                       counts={k: v[1] for k, v in self.shadow_writes.items()},
                                       readback_modeled=False, hardware_effects_modeled=False)
        result['halt_pulses'] = dict(count=self.__dict__.get('halt_pulses', 0), halt_modeled=False)
        result['clock_pause'] = dict(writes=self.pause_writes, total_requested_units=self.pause_units,
                                    last_value=self.pause_last, stall_modeled=False, units_calibrated=False)
        return result


class MAOInterruptRegisters:
    """MAO interrupt control latches and a clear request, with no pending status."""
    offsets = (0x320, 0x324, 0x328, 0x32C)

    def __init__(self, initial_word=None):
        if initial_word is not None and not 0 <= initial_word <= 0xFFFFFFFF:
            raise ValueError('MAO IRQ initial word must fit 32 bits')
        self.initial_word = initial_word
        self.values = {} if initial_word is None else {0x328: initial_word, 0x32C: initial_word}
        self.reads = self.writes = self.clear_requests = 0
        self.last_clear_request = None
        self.history = []

    def read(self, offset, size):
        if size != 4 or offset not in self.values:
            raise UnsupportedRegister(f'Unknown MAO interrupt word {offset:#x}/{size}')
        self.reads += 1
        return self.values[offset]

    def write(self, offset, size, value):
        if size != 4 or offset not in self.offsets or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister('Unknown MAO interrupt write')
        if offset == 0x320:
            self.clear_requests += 1
            self.last_clear_request = value
        else:
            self.values[offset] = value
        self.writes += 1
        if len(self.history) < 128:
            self.history.append(dict(offset=offset, value=value))

    def state(self):
        return dict(initial_word_hypothesis=self.initial_word, registers=self.values,
                    reads=self.reads, writes=self.writes, write_history=self.history,
                    clear_requests=self.clear_requests, last_clear_request=self.last_clear_request,
                    pending_state_modeled=False, irq_delivery_modeled=False)


class TimerCompareRegisters:
    """Observed compare writes and an explicit, unverified post-write status bit."""
    def __init__(self, counter_value, status_bit0=None):
        if status_bit0 not in (None, 0, 1):
            raise ValueError('Timer write status hypothesis must be 0 or 1')
        self.counter_value = counter_value
        self.status_bit0 = status_bit0
        self.value = self.last_write_counter = None
        self.writes = self.status_reads = 0
        self.status_pending = False
        self.history = []
        self.armed = False
        self.expirations = 0

    def write(self, size, value):
        if size != 4 or not 0 <= value <= 0xFFFFFFFF:
            raise UnsupportedRegister('Unknown timer compare write')
        self.value = value
        self.last_write_counter = self.counter_value()
        self.writes += 1
        self.status_pending = True
        self.armed = True
        if len(self.history) < 64:
            self.history.append(value)

    def due(self):
        """Hypothesis: absolute match against the free-running counter, counted from the write.

        A compare value already behind the counter fires only after the 32-bit wrap.
        """
        if not self.armed:
            return False
        start = self.last_write_counter
        return ((self.counter_value() - start) & 0xFFFFFFFF) >= ((self.value - start) & 0xFFFFFFFF)

    def ticks_until_due(self):
        """Counter ticks left until due() turns true (0 when already due); None when not armed."""
        if not self.armed:
            return None
        start = self.last_write_counter
        target = (self.value - start) & 0xFFFFFFFF
        return max(0, target - ((self.counter_value() - start) & 0xFFFFFFFF))

    def expire(self):
        self.armed = False
        self.expirations += 1

    def read_status(self, size):
        if size != 4 or self.status_bit0 is None or not self.status_pending:
            raise UnsupportedRegister('Unknown timer post-write status')
        self.status_pending = False
        self.status_reads += 1
        return self.status_bit0

    def state(self):
        return dict(compare_value=self.value, writes=self.writes, write_history=self.history,
                    last_write_counter=self.last_write_counter, status_reads=self.status_reads,
                    status_bit0_hypothesis=self.status_bit0, status_pending=self.status_pending,
                    upper_status_bits_known=False, synchronization_modeled=False,
                    expiration_modeled=False, irq_delivery_modeled=False,
                    armed=self.armed, expirations=self.expirations)


class PMICRegisters:
    """Byte registers of the SBI-attached PMIC; every initial value is an explicit hypothesis.

    Reads of a register return its hypothesis value until the guest writes it, then the
    last written byte. Unknown registers stop emulation. Analog effects, interrupts and
    read-only status semantics are not modeled.
    """
    name, option = 'PMIC', '--pmic-reg'

    def __init__(self, initial=None, fill=None):
        initial = dict(initial or {})
        for address, value in initial.items():
            if not (0 <= address <= 0xFF and 0 <= value <= 0xFF):
                raise ValueError('PMIC register hypotheses must be byte address=byte value')
        if fill is not None and not 0 <= fill <= 0xFF:
            raise ValueError('PMIC fill hypothesis must be a byte')
        self.initial = initial
        self.fill = fill  # explicit value for every register not listed in initial
        self.values = dict(initial)
        if fill is not None:
            self.values = {address: initial.get(address, fill) for address in range(0x100)}
        self.read_log = []
        self.write_log = []
        self.reads = self.writes = 0

    # Power key interrupt (pm_isr hooked on GPIO 40 by pm_init_delayed). PMIC IRQ table
    # 0x032A3A1C: irq 0x0C pressed / 0x0D released = mask 0x3A, status 0x33 (write 1 to clear),
    # real-time 0x41, bits 0x08 / 0x04; block table 0x0300E1BC: block of irqs 0x08-0x0F = 0x30 bit 0x08.
    PWR_MASTER, PWR_MASTER_BIT, PWR_STATUS, PWR_MASK, PWR_RT = 0x30, 0x08, 0x33, 0x3A, 0x41
    PWR_PRESSED, PWR_RELEASED = 0x08, 0x04

    def enable_power_key(self):
        self.__dict__.setdefault('pwr_down', False)
        self.__dict__.setdefault('pwr_pending', 0)
        self.__dict__['pwr_model'] = True

    def power_key(self, pressed):
        """Pin change of the power key: latch the pressed or released status bit."""
        if self.pwr_down != pressed:
            self.pwr_down = pressed
            self.pwr_pending |= self.PWR_PRESSED if pressed else self.PWR_RELEASED

    def irq_asserted(self):
        return bool(self.__dict__.get('pwr_model') and self.pwr_pending & ~self.values.get(self.PWR_MASK, 0xFF))

    def modeled_value(self, address):
        if not self.__dict__.get('pwr_model'):
            return self.values[address]
        if address == self.PWR_STATUS:
            return self.pwr_pending
        if address == self.PWR_MASTER:
            return (self.values[address] & ~self.PWR_MASTER_BIT) | (self.PWR_MASTER_BIT if self.irq_asserted() else 0)
        if address == self.PWR_RT:
            return (self.values[address] & ~self.PWR_PRESSED) | (self.PWR_PRESSED if self.pwr_down else 0)
        return self.values[address]

    def read(self, slave, address):
        if address not in self.values:
            raise UnsupportedRegister(f'Unknown {self.name} register {address:#04x} (slave {slave:#x}); use {self.option}')
        self.reads += 1
        value = self.modeled_value(address)
        if len(self.read_log) < 128:
            self.read_log.append(dict(slave=slave, address=address, value=value))
        return value

    def write(self, slave, address, value):
        if self.__dict__.get('pwr_model') and address == self.PWR_STATUS:
            self.pwr_pending &= ~value  # write 1 to clear
        self.values[address] = value
        self.writes += 1
        if len(self.write_log) < 128:
            self.write_log.append(dict(slave=slave, address=address, value=value))

    def state(self):
        changed = {a: v for a, v in self.values.items() if a not in self.initial and v != self.fill}
        return dict(initial_hypotheses=self.initial, fill_hypothesis=self.fill,
                    registers=self.values if self.fill is None else changed, reads=self.reads,
                    writes=self.writes, read_log=self.read_log, write_log=self.write_log,
                    readback_after_write_modeled=True, analog_effects_modeled=False,
                    interrupts_modeled=False)


class BbrxRegisters(PMICRegisters):
    """Byte registers of the ADIE BBRX part reached over aux SBI channel 2; values are explicit hypotheses."""
    name, option = 'BBRX', '--bbrx-reg'


class RTR6285Registers(PMICRegisters):
    """Byte registers of the RTR6285 RF transceiver over aux SBI channel 1 (routing inferred from
    rtr6285_* -> sbi_write_byte(device 3)); every initial value is an explicit hypothesis."""
    name, option = 'RTR6285', '--rtr6285-reg'


class AdieRegisters(PMICRegisters):
    """Byte registers of the codec analog die (ADIE) written by adie_init over SBI channel 1.

    No initial value is known: a read before a guest write stops emulation unless the
    register was given an explicit hypothesis (seed, --adie-reg).
    """
    name, option = 'ADIE', '--adie-reg'

    def seed(self, initial):
        for address, value in initial.items():
            if not (0 <= address <= 0xFF and 0 <= value <= 0xFF):
                raise ValueError('ADIE register hypotheses must be byte address=byte value')
        self.initial = {**self.initial, **initial}
        self.values.update(initial)

    # adie_read_adc_conv (0x01800B20) reads 0x54, 0x53, 0x4F; adie_adc_sbi_callback (0x00F8030C):
    # 0x54 bit 0 = conversion done, 0x53 = result (8-bit mode when 0x4F bits 2-3 are 0).
    # The AMUX channel is the high nibble of PMIC register 0x1D (pm_adc_config_mux 0x00F801F0).
    ADC_STATUS, ADC_RESULT, ADC_RESOLUTION, PMIC_AMUX = 0x54, 0x53, 0x4F, 0x1D

    adc_codes = None
    adc_pmic = None
    adc_log = ()

    def set_adc(self, codes, pmic):
        if pmic is None or any(not 0 <= c <= 0xF or not 0 <= v <= 0xFF for c, v in codes.items()):
            raise ValueError('ADIE ADC codes need the PMIC model and channel 0..15 = 8-bit code')
        self.adc_codes, self.adc_pmic, self.adc_log = dict(codes), pmic, []

    def read(self, slave, address):
        if self.adc_codes is None or address not in (self.ADC_STATUS, self.ADC_RESULT):
            return super().read(slave, address)
        if self.values.get(self.ADC_RESOLUTION, 0xFF) & 0xC:
            raise UnsupportedRegister('ADIE ADC read outside the 8-bit mode (0x4F bits 2-3)')
        mux = self.adc_pmic.values.get(self.PMIC_AMUX)
        channel = None if mux is None else mux >> 4
        if channel not in self.adc_codes:
            raise UnsupportedRegister(f'ADIE ADC code for AMUX channel {channel!r} not given; use --adie-adc-code')
        self.reads += 1
        if address == self.ADC_STATUS:
            return 0x01  # conversion done at once
        if len(self.adc_log) < 64:
            self.adc_log.append(dict(channel=channel, prescale=mux & 0xF, code=self.adc_codes[channel]))
        return self.adc_codes[channel]

    def state(self):
        result = super().state()
        if self.adc_codes is not None:
            result.update(adc_code_hypotheses=self.adc_codes, adc_conversions=self.adc_log,
                          adc_timing_modeled=False)
        return result


class SSBIChannels:
    """SSBI-like channels 0x80005000+n*0x100 programmed by AMSS 0x00FC1EC4.

    Layout inferred from use (CTL +0, RESET +4, CMD +8, RD +0x10, STATUS +0x14).
    +0 starts with a discarded load overwritten by a full store of 0x18001; later
    masked updates read back the last guest write. +4 receives constant 1.
    Explicitly attached slaves support immediate byte-register transfers.
    Physical serial timing, analog behavior and interrupts are not modeled.
    """
    channels = range(3)  # n=3 +0x10 would collide with MAO word 0x80005310
    control_mask = 0x1FFFF

    def __init__(self, busy_bit0=None, pmic=None, adie=None):
        if busy_bit0 not in (None, 0, 1):
            raise ValueError('SSBI busy hypothesis must be 0 or 1')
        self.busy_bit0 = busy_bit0
        self.pmic = pmic
        if adie is None and pmic is not None:
            adie = AdieRegisters()
        self.adie = adie
        # Channel routing inferred from callers: pm_* drivers use channel 0, adie_* use channel 1.
        self.slaves = {0: pmic, 1: adie}
        self.control = {}
        self.enable = {}
        self.reads = self.writes = self.discarded_reads = self.busy_reads = 0
        self.commands = 0
        self.done_pending = False
        self.read_data = None

    def owns(self, offset):
        return offset & 0xFF in (0, 4, 8, 0x10, 0x14) and offset >> 8 in self.channels

    def completion_status(self):
        # Low nibble of 0x80000494 polled by 0x00FC2132; 0xF is a representative.
        if not self.done_pending:
            raise UnsupportedRegister('SBI completion status without a pending command')
        self.done_pending = False
        return 0xF

    def read(self, offset, size, discarded=False, busy_poll=False):
        if offset & 0xFF == 0x10 and not busy_poll and not discarded:
            if size != 4 or self.read_data is None or self.done_pending:
                raise UnsupportedRegister(f'SBI read data {offset:#x} without completed read command')
            value, self.read_data = self.read_data, None
            self.reads += 1
            return value
        if busy_poll:
            if size != 4 or offset & 0xFF != 0x14 or self.busy_bit0 is None:
                raise UnsupportedRegister(f'Unknown SSBI busy read {offset:#x}')
            self.busy_reads += 1
            self.reads += 1
            return self.busy_bit0  # only bit 0 consumed; upper bits represented by zero
        if size == 4 and offset & 0xFF == 0 and offset in self.control and not discarded:
            self.reads += 1
            return self.control[offset]
        if size == 4 and offset & 0xFF == 0 and discarded and offset not in self.control:
            self.discarded_reads += 1
            self.reads += 1
            return 0  # replaced by LDR =0x18001 before the original STR
        raise UnsupportedRegister(f'Unknown SSBI channel read {offset:#x}/{size}')

    def write(self, offset, size, value):
        if offset & 0xFF == 8:
            return self.command(offset, size, value)
        if size == 4 and offset & 0xFF == 4 and value == 1:
            self.enable[offset] = value
        elif size == 4 and offset & 0xFF == 0 and 0 <= value <= self.control_mask:
            self.control[offset] = value
        else:
            raise UnsupportedRegister(f'Unknown SSBI channel write {offset:#x}={value:#x}')
        self.writes += 1

    def command(self, offset, size, value):
        ctl = self.control.get(offset & ~0xFF)
        target = self.slaves.get(offset >> 8)
        if (size != 4 or target is None or ctl is None or self.done_pending
                or value & ~0x01FF00FF or (value & 0x01000000 and value & 0xFF)):
            raise UnsupportedRegister(f'Unsupported SBI command {offset:#x}={value:#x}')
        slave, address = (ctl >> 8) & 0x3F, (value >> 16) & 0xFF
        if value & 0x01000000:
            self.read_data = target.read(slave, address)
        else:
            target.write(slave, address, value & 0xFF)
            self.read_data = None
        self.commands += 1
        self.writes += 1
        self.done_pending = True

    def state(self):
        return dict(control=self.control, enable=self.enable, reads=self.reads, writes=self.writes,
                    commands=self.commands, pmic=self.pmic.state() if self.pmic else None,
                    adie=self.adie.state() if self.adie else None, channel_routing={0: 'PMIC', 1: 'ADIE'},
                    discarded_reads=self.discarded_reads, busy_bit0_hypothesis=self.busy_bit0,
                    busy_reads=self.busy_reads, readback_after_write_modeled=True,
                    transfers_modeled=False, irq_delivery_modeled=False)


class SlowCounter:
    """Inferred free-running time source read twice by guest 0xF00108D0.

    The value advances with instruction-hook count, not wall time. Neither its
    frequency nor relationship to real CPU cycles has been measured.
    """
    base = 0x80005000
    size = 0x1000

    def __init__(self, instruction_count, instructions_per_tick=128, watchdog=False, mao_irq_word=None, timer_write_status_bit0=None, ssbi_busy_bit0=None, pmic=None):
        if instructions_per_tick <= 0:
            raise ValueError('Counter scale must be positive')
        self.instruction_count = instruction_count
        self.instructions_per_tick = instructions_per_tick
        self.watchdog = watchdog
        self.watchdog_kicks = 0
        self.last_watchdog_kick = None
        self.mao_registers = {}
        self.mao_reads = self.mao_writes = 0
        self.mao_interrupt = MAOInterruptRegisters(mao_irq_word)
        self.timer_compare = TimerCompareRegisters(lambda: self.ticks(), timer_write_status_bit0)
        self.ssbi_channels = SSBIChannels(ssbi_busy_bit0, pmic)

    def ticks(self):
        # base_* stay 0 until set_scale re-bases the count (snapshots predating it lack them).
        base_ticks = self.__dict__.get('base_ticks', 0)
        base_instructions = self.__dict__.get('base_instructions', 0)
        return (base_ticks + (self.instruction_count() - base_instructions) // self.instructions_per_tick) & 0xFFFFFFFF

    def instructions_until_tick(self, ticks):
        """Instructions until the counter has advanced by `ticks` from its current value."""
        if ticks <= 0:
            return 0
        elapsed = self.instruction_count() - self.__dict__.get('base_instructions', 0)
        return ticks * self.instructions_per_tick - elapsed % self.instructions_per_tick

    def set_scale(self, instructions_per_tick):
        """Change the instructions per tick from now on; the count continues from its current value."""
        if instructions_per_tick <= 0:
            raise ValueError('Counter scale must be positive')
        self.__dict__['base_ticks'] = self.ticks()
        self.__dict__['base_instructions'] = self.instruction_count()
        self.instructions_per_tick = instructions_per_tick

    def read(self, offset, size, discarded_channel=False, busy_poll=False):
        if self.ssbi_channels.owns(offset) or discarded_channel or busy_poll:
            return self.ssbi_channels.read(offset, size, discarded=discarded_channel, busy_poll=busy_poll)
        if offset == 0x4C0:
            return self.timer_compare.read_status(size)
        if offset in self.mao_interrupt.offsets:
            return self.mao_interrupt.read(offset, size)
        if offset == 0x338 and size == 4 and offset in self.mao_registers:
            self.mao_reads += 1
            return self.mao_registers[offset]
        if offset != 0x408 or size != 4:
            raise UnsupportedRegister(f'Unknown slow-counter read {offset:#x}/{size}')
        return self.ticks()

    def write(self, offset, size, value):
        if self.ssbi_channels.owns(offset):
            return self.ssbi_channels.write(offset, size, value)
        if offset == 0x4C4:
            return self.timer_compare.write(size, value)
        if offset in self.mao_interrupt.offsets:
            return self.mao_interrupt.write(offset, size, value)
        # 0x33C=4 is a further full constant store at 0x025404DC (RAM-flag guarded).
        constants = {0x310: (0x80,), 0x33C: (0, 4), 0x36C: (0,), 0x344: (1,), 0x318: (0x630008,)}
        if size == 4 and ((offset in constants and value in constants[offset])
                          or (offset == 0x338 and 0 <= value <= 0xFFFFFFFF)):
            self.mao_registers[offset] = value
            self.mao_writes += 1
            return
        if self.watchdog and offset == 0x40C and size == 4 and value == 1:
            # Guest dog.c service routine 0x01B4DFDE. Watchdog expiry is not modeled.
            self.watchdog_kicks += 1
            self.last_watchdog_kick = self.instruction_count()
            return
        if self.watchdog and offset == 0x410 and size == 4 and value in (0, 1):
            # dog_autokick (0x01B4DFE6): after the 0x40C kick, a non-zero argument stores 1 here.
            # Read as the auto-kick enable for sleep; recorded only, no hardware effect modeled.
            self.__dict__['watchdog_autokick'] = value
            self.__dict__['watchdog_autokick_writes'] = self.__dict__.get('watchdog_autokick_writes', 0) + 1
            return
        raise UnsupportedRegister(f'Unknown slow-counter write {offset:#x}/{size}')

    def state(self):
        return dict(value=self.read(0x408, 4), instructions_per_tick=self.instructions_per_tick,
                    calibrated=False, interrupts=False, watchdog_service=self.watchdog,
                    mao_interrupt=self.mao_interrupt.state(),
                    timer_compare=self.timer_compare.state(), ssbi_channels=self.ssbi_channels.state(),
                    watchdog_kicks=self.watchdog_kicks, last_watchdog_kick=self.last_watchdog_kick,
                    watchdog_autokick=self.__dict__.get('watchdog_autokick'),
                    watchdog_autokick_writes=self.__dict__.get('watchdog_autokick_writes', 0),
                    mao_initialization=dict(registers=self.mao_registers, reads=self.mao_reads,
                                            writes=self.mao_writes, control_readback_offsets=[0x338],
                                            hardware_effects_modeled=False),
                    watchdog_expiry_modeled=False)
