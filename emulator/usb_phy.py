"""Explicit ULPI Function Control subset; analog/reset effects stay unsupported."""
from .devices import UnsupportedRegister


class USBOTGStatus:
    """Explicit static OTG inputs plus digital control/W1C/enable fields."""
    CONTROL_MASK = 0xFF
    INPUT_MASK = 0x7F00
    STATUS_MASK = 0x7F0000
    ENABLE_MASK = 0x7F000000
    MASK = CONTROL_MASK | INPUT_MASK | STATUS_MASK | ENABLE_MASK

    def __init__(self, word):
        if not isinstance(word, int) or not 0 <= word <= 0xFFFFFFFF or word & ~self.MASK:
            raise ValueError('USB OTGSC seed contains unsupported/reserved bits')
        self.initial_word = word
        self.inputs = word & self.INPUT_MASK
        self.controls = word & self.CONTROL_MASK
        self.status = word & self.STATUS_MASK
        self.enable = word & self.ENABLE_MASK
        self.reads = 0
        self.writes = []

    def word(self):
        return self.inputs | self.controls | self.status | self.enable

    def read(self):
        self.reads += 1
        return self.word()

    def write(self, value):
        if not 0 <= value <= 0xFFFFFFFF or value & ~self.MASK:
            raise UnsupportedRegister(f'Unsupported USB OTGSC write {value:#x}')
        before = self.word()
        self.controls = value & self.CONTROL_MASK
        self.enable = value & self.ENABLE_MASK
        self.status &= ~(value & self.STATUS_MASK)
        if len(self.writes) < 64:
            self.writes.append(dict(value=value, before=before, after=self.word()))

    def state(self):
        return dict(initial_word_hypothesis=self.initial_word, word=self.word(),
                    inputs=self.inputs, controls=self.controls, interrupt_status=self.status,
                    interrupt_enable=self.enable, reads=self.reads, writes=self.writes,
                    inputs_static_assumed=True, irq_delivery_modeled=False,
                    timer_toggle_modeled=False, physical_control_effects_modeled=False)


class USBInterruptMask:
    """Low USBINTR enable bits only; no events or IRQ delivery are synthesized."""
    MASK = 0x1FF

    def __init__(self):
        self.word = None
        self.reads = 0
        self.writes = []

    def read(self):
        if self.word is None:
            raise UnsupportedRegister('USBINTR read before guest write; reset value unknown')
        self.reads += 1
        return self.word

    def write(self, value):
        if not 0 <= value <= self.MASK:
            raise UnsupportedRegister(f'Unsupported USBINTR enable mask {value:#x}')
        self.word = value
        if len(self.writes) < 64:
            self.writes.append(value)

    def state(self):
        return dict(word=self.word, reads=self.reads, writes=self.writes,
                    supported_mask=self.MASK, reset_value_modeled=False,
                    irq_delivery_modeled=False, events_generated=False)

    def invalidate(self):
        # A controller reset must not leave an old software mask readable as current.
        # Its reset value remains unknown until another guest write.
        self.word = None


class USBModeRegister:
    """Write-then-readback USBMODE (+0x1A8) subset; no reset value is invented."""
    MASK = 0x3F  # CM[1:0], ES, SLOM, SDIS, VBPS in the common layout.
    MODES = {0: 'idle', 2: 'device', 3: 'host'}

    def __init__(self):
        self.word = None
        self.reads = 0
        self.writes = []

    def read(self):
        if self.word is None:
            raise UnsupportedRegister('USBMODE read before any guest write; reset value unknown')
        self.reads += 1
        return self.word

    def write(self, value):
        if not 0 <= value <= 0xFFFFFFFF or value & ~self.MASK or value & 3 not in self.MODES:
            raise UnsupportedRegister(f'Unsupported USBMODE write {value:#x}')
        self.word = value
        if len(self.writes) < 64:
            self.writes.append(value)

    def state(self):
        return dict(word=self.word, controller_mode=None if self.word is None else self.MODES[self.word & 3],
                    reads=self.reads, writes=self.writes, reset_value_modeled=False,
                    mode_effects_modeled=False)


class ULPIFunctionControl:
    addresses = (0x04, 0x05, 0x06)

    def __init__(self, value):
        if not 0 <= value <= 0x7F or value & 0x20:
            raise ValueError('ULPI Function Control seed must fit 0x7F with RESET bit clear')
        self.initial_value = self.value = value
        self.writes = []

    def read(self, address):
        if address not in self.addresses:
            raise UnsupportedRegister(f'Unknown ULPI Function Control address {address:#x}')
        return self.value

    def write(self, address, data):
        if address not in self.addresses or not 0 <= data <= 0x7F:
            raise UnsupportedRegister(f'Unknown ULPI Function Control write {address:#x}={data:#x}')
        before = self.value
        after = data if address == 4 else (before | data) if address == 5 else (before & ~data)
        if after & 0x20:
            raise UnsupportedRegister('ULPI PHY RESET effects are not modeled')
        self.value = after
        if len(self.writes) < 64:
            self.writes.append(dict(address=address, data=data, before=before, after=after))

    def state(self):
        return dict(initial_value_hypothesis=self.initial_value, value=self.value,
                    writes=self.writes, analog_effects_modeled=False, reset_effects_modeled=False)


class ULPIInterfaceControl:
    """ULPI Interface Control (0x07 write, 0x08 set, 0x09 clear); digital value only."""
    addresses = (0x07, 0x08, 0x09)

    def __init__(self, value):
        if not 0 <= value <= 0xFF:
            raise ValueError('ULPI Interface Control seed must be a byte')
        self.initial_value = self.value = value
        self.writes = []

    def read(self, address):
        if address not in self.addresses:
            raise UnsupportedRegister(f'Unknown ULPI Interface Control address {address:#x}')
        return self.value

    def write(self, address, data):
        if address not in self.addresses or not 0 <= data <= 0xFF:
            raise UnsupportedRegister(f'Unknown ULPI Interface Control write {address:#x}={data:#x}')
        before = self.value
        self.value = data if address == 7 else (before | data) if address == 8 else (before & ~data)
        if len(self.writes) < 64:
            self.writes.append(dict(address=address, data=data, before=before, after=self.value))

    def state(self):
        return dict(initial_value_hypothesis=self.initial_value, value=self.value, writes=self.writes,
                    serial_mode_or_clock_suspend_effects_modeled=False)
