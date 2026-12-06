"""Serve NV items from a real-phone dump (tools/nv_dump.py) at nvio_read_item.

S0189128 reads every plain NV item through

    nv_stat_enum nvio_read_item(u16 item, u8 index, void *data, u32 size)   @ 0x00593DA4

with size taken from the firmware's item table (0x016807A4, 8 bytes per item:
+0 size, +4 index count, +6 valid flag). It returns 0 (done), 5 (not active) or 4
(fail). nvio_write_item (0x00594388) has the same arguments.

The dump holds what DIAG NV_READ returned for index 0: 128 bytes laid out like
nv_item_type, so an indexed item's first byte is the index and its value follows.
A read is answered from the dump only when the dump can answer it whole: index 0,
value no longer than the dump holds, and the firmware has not written the item
itself since boot (from then on its own EFS copy is the truth). Everything else
falls through to the firmware's own read and is logged.

The dump comes from S0189123, not S0189128: item numbers are assumed to be the same.
"""
import json
import struct

READ_ITEM = 0x00593DA4
WRITE_ITEM = 0x00594388
ITEM_TABLE = 0x016807A4
ITEM_LIMIT = 0x1ABA
DONE, NOT_ACTIVE = 0, 5
DUMP_SIZE = 128


class NVDumpOverride:
    def __init__(self, dump):
        self.items = {int(k, 16): bytes.fromhex(v) for k, v in dump['items'].items()}
        self.not_active = {int(k, 16) for k in dump['not_active']}
        for data in self.items.values():
            if len(data) != DUMP_SIZE:
                raise ValueError('NV dump item is not 128 bytes')
        self.written = set()
        self.served = {}        # item -> 'data' / 'not active'
        self.fallthrough = {}   # item -> reason
        self.write_count = 0

    @classmethod
    def load(cls, path):
        with open(path, encoding='utf-8') as file:
            return cls(json.load(file))

    def answer(self, item, index, size, indexed):
        """Return (status, bytes to store at data) or None to let the firmware read."""
        reason = None
        if item in self.written:
            reason = 'written by firmware'
        elif index != 0:
            reason = f'index {index} not in dump'
        elif item in self.not_active:
            self.served[item] = 'not active'
            return NOT_ACTIVE, b''
        elif item not in self.items:
            reason = 'not in dump'
        else:
            value = self.items[item][1:] if indexed else self.items[item]
            if indexed and self.items[item][0] != 0:
                reason = 'dump index byte is not 0'
            elif size > len(value):
                reason = f'size {size} longer than dump'
            else:
                self.served[item] = 'data'
                return DONE, value[:size]
        self.fallthrough.setdefault(item, reason)
        return None

    def note_write(self, item):
        self.write_count += 1
        self.written.add(item)

    def service(self, engine, address):
        """Called on every instruction; True if it redirected execution."""
        if address == WRITE_ITEM:
            from unicorn.arm_const import UC_ARM_REG_R0
            self.note_write(engine.reg_read(UC_ARM_REG_R0) & 0xFFFF)
            return False
        if address != READ_ITEM:
            return False
        from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                       UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        item = engine.reg_read(UC_ARM_REG_R0) & 0xFFFF
        if item >= ITEM_LIMIT:
            return False
        index = engine.reg_read(UC_ARM_REG_R1) & 0xFF
        data = engine.reg_read(UC_ARM_REG_R2)
        size = engine.reg_read(UC_ARM_REG_R3)
        count, = struct.unpack('<H', bytes(engine.mem_read(ITEM_TABLE + 8 * item + 4, 2)))
        result = self.answer(item, index, size, count != 0)
        if result is None:
            return False
        status, value = result
        if value:
            engine.mem_write(data, value)
        engine.reg_write(UC_ARM_REG_R0, status)
        engine.reg_write(UC_ARM_REG_PC, engine.reg_read(UC_ARM_REG_LR))
        return True

    def state(self):
        hexed = lambda d: {f'{k:#06x}': v for k, v in sorted(d.items())}  # noqa: E731
        return dict(dump_items=len(self.items), dump_not_active=len(self.not_active),
                    served=hexed(self.served), fallthrough=hexed(self.fallthrough),
                    firmware_writes=self.write_count,
                    written_items=[f'{k:#06x}' for k in sorted(self.written)])
