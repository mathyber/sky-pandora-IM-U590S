"""Narrow early-boot register models inferred from the guest's own code."""


class UnsupportedRegister(ValueError):
    pass


class EarlyInterruptRegisters:
    """SURF interrupt setup window; no IRQ delivery and no invented read status.

    Guest 0xF0012F70 writes priority/config slot 28 at 0x4B0 + 28*4.
    Guest 0xF00131B4 writes two enable masks at 0x430/434.
    Guest 0xF0013020 writes single-bit acknowledgements at 0x400/404.
    The precise silicon register names remain hypotheses.
    """
    base = 0x80000000
    size = 0x1000

    def __init__(self, timer_setup=False):
        self.config = {}
        self.enable = [0, 0]
        self.acknowledged = [0, 0]
        self.timer_setup = timer_setup
        self.timer_control = None

    def write(self, offset, size, value):
        if size != 4 or offset % 4:
            raise UnsupportedRegister(f'Unsupported interrupt write {offset:#x}/{size}')
        if offset == 0xB34 and self.timer_setup and value == 2:
            # Guest 0xF0012ECC: disable/setup of probable kernel tick source.
            # No running counter, completion flags or IRQ are synthesized.
            self.timer_control = value
        elif offset == 0x520:
            self.config[offset] = value
        elif offset in (0x430, 0x434):
            self.enable[(offset-0x430)//4] = value
        elif offset in (0x400, 0x404):
            self.acknowledged[(offset-0x400)//4] |= value
        else:
            raise UnsupportedRegister(f'Unknown interrupt write {offset:#x}')

    def read(self, offset, size):
        if size == 4 and offset in (0x430, 0x434):
            return self.enable[(offset-0x430)//4]
        raise UnsupportedRegister(f'Unknown interrupt read {offset:#x}/{size}')

    def state(self):
        return dict(config=self.config, enable=self.enable, acknowledged=self.acknowledged,
                    irq_delivery=False, timer_control=self.timer_control)


class SlowCounter:
    """Inferred free-running time source read twice by guest 0xF00108D0.

    The value advances with instruction-hook count, not wall time. Neither its
    frequency nor relationship to real CPU cycles has been measured.
    """
    base = 0x80005000
    size = 0x1000

    def __init__(self, instruction_count, instructions_per_tick=128, watchdog=False):
        if instructions_per_tick <= 0:
            raise ValueError('Counter scale must be positive')
        self.instruction_count = instruction_count
        self.instructions_per_tick = instructions_per_tick
        self.watchdog = watchdog
        self.watchdog_kicks = 0
        self.last_watchdog_kick = None

    def read(self, offset, size):
        if offset != 0x408 or size != 4:
            raise UnsupportedRegister(f'Unknown slow-counter read {offset:#x}/{size}')
        return (self.instruction_count() // self.instructions_per_tick) & 0xFFFFFFFF

    def write(self, offset, size, value):
        if self.watchdog and offset == 0x40C and size == 4 and value == 1:
            # Guest dog.c service routine 0x01B4DFDE. Watchdog expiry is not modeled.
            self.watchdog_kicks += 1
            self.last_watchdog_kick = self.instruction_count()
            return
        raise UnsupportedRegister(f'Unknown slow-counter write {offset:#x}/{size}')

    def state(self):
        return dict(value=self.read(0x408, 4), instructions_per_tick=self.instructions_per_tick,
                    calibrated=False, interrupts=False, watchdog_service=self.watchdog,
                    watchdog_kicks=self.watchdog_kicks, last_watchdog_kick=self.last_watchdog_kick,
                    watchdog_expiry_modeled=False)
