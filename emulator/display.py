"""Read-only milestones from verified S0189128 symbol/address pairs."""
import struct
from unicorn.arm_const import UC_ARM_REG_R0
from .bootstrap import S0189128_SHA, section_directory


DISPLAY_SITES = {
    0x00239CBC: 'disp_oem_gpio_init',
    0x0023A20E: 'disp_oem_init',
    0x00239CD6: 'disp_oem_update',
    0x00F3B5F2: 'mddi_host_init',
    0x00F3B6E0: 'mddi_host_init',
    0x027EC380: 'mdp_init',
}


class DisplayTrace:
    def __init__(self, firmware, capacity=64):
        if firmware.sha256 != S0189128_SHA:
            raise ValueError('Display milestones require verified S0189128')
        section = section_directory(firmware.data)['SYMBOL']
        symbols = firmware.data[section['offset']:section['offset']+section['size']]
        for address, name in DISPLAY_SITES.items():
            if struct.pack('<I', address)+name.encode('ascii') not in symbols:
                raise ValueError(f'Unverified display symbol {name}')
            if not any(s.virtual <= address < s.virtual+s.file_size and s.flags & 1
                       for s in firmware.segments):
                raise ValueError(f'Display symbol outside executable payload: {name}')
        self.sites = DISPLAY_SITES
        self.capacity = capacity
        self.events = []
        self.total_events = 0

    def observe(self, engine, address, instruction_count):
        if address not in self.sites:
            return
        self.total_events += 1
        if len(self.events) < self.capacity:
            self.events.append(dict(pc=address, name=self.sites[address],
                                    instruction_count=instruction_count,
                                    arguments={f'r{i}': engine.reg_read(UC_ARM_REG_R0+i)
                                               for i in range(4)}))

    def summary(self):
        return dict(watched_sites=[dict(pc=address, name=name) for address, name in self.sites.items()],
                    events=self.events, dropped_events=self.total_events-len(self.events),
                    observation_only=True, frame_captured=False)
