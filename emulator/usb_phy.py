"""Explicit ULPI Function Control subset; analog/reset effects stay unsupported."""
from .devices import UnsupportedRegister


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
