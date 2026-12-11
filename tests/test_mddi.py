"""MDDI descriptor layout reconstructed from guest-generated lists."""
import struct
import unittest
from pathlib import Path

from emulator.devices import MDDIHostRegisters
from emulator.mddi_video import decode_packet, assemble
from emulator.firmware import Firmware


class FirmwarePanelTests(unittest.TestCase):
    def test_original_memory_clear_handles_zero_and_short_lengths(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
        from emulator.diagnostics import MEMFILL_ENTRY, memory_fill_snapshot
        from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                       UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_CPSR, UC_ARM_REG_PC)
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            self.skipTest('Local S0189128 PDL required')
        firmware = Firmware(paths[0])
        if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            self.skipTest('Different firmware')
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        uc.mem_map(0x18D3000, 0x1000)
        uc.mem_map(0x70000000, 0x20000)
        for segment in firmware.segments:
            lo, hi = max(segment.virtual, 0x18D3000), min(segment.virtual+segment.file_size, 0x18D4000)
            if lo < hi:
                uc.mem_write(lo, firmware.data[segment.offset+lo-segment.virtual:
                                                segment.offset+hi-segment.virtual])
        calls = []
        uc.hook_add(UC_HOOK_CODE, lambda machine, address, size, context:
                    calls.append(memory_fill_snapshot(machine, 0, lambda ptr, n: bytes(machine.mem_read(ptr, n)))),
                    begin=MEMFILL_ENTRY, end=MEMFILL_ENTRY)
        for length in (0, 1, 3, 4, 16, 24, 32, 36, 64, 1000):
            uc.mem_write(0x70001000, b'\x55'*1024)
            for reg, value in ((UC_ARM_REG_R0, 0x70001000), (UC_ARM_REG_R1, length),
                               (UC_ARM_REG_SP, 0x7000FFF0), (UC_ARM_REG_LR, 0x70011001),
                               (UC_ARM_REG_CPSR, 0xD3)):
                uc.reg_write(reg, value)
            uc.emu_start(0x18D34A9, 0x70011000, count=10000)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70011000)
            self.assertEqual(bytes(uc.mem_read(0x70001000, 1024)), b'\0'*length+b'\x55'*(1024-length))
            self.assertEqual((calls[-1]['length'], calls[-1]['fill_word'], calls[-1]['caller_lr']),
                             (length, 0, 0x70011001))

    def test_driver_geometry_and_mirrored_window_mapping(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
        from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                       UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
                                       UC_ARM_REG_LR, UC_ARM_REG_CPSR, UC_ARM_REG_PC)
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            self.skipTest('Local S0189128 PDL required')
        firmware = Firmware(paths[0])
        if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            self.skipTest('Different firmware')
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        for base, size in ((0x58D000, 0x1000), (0x58DC000, 0x1000), (0x30FD000, 0x1000),
                           (0x638000, 0x1000), (0x70000000, 0x20000)):
            uc.mem_map(base, size)
        for segment in firmware.segments:
            lo, hi = max(segment.virtual, 0x58D000), min(segment.virtual+segment.file_size, 0x58E000)
            if lo < hi:
                uc.mem_write(lo, firmware.data[segment.offset+lo-segment.virtual:
                                                segment.offset+hi-segment.virtual])

        def call(entry, args):
            for reg, value in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
                uc.reg_write(reg, value)
            for reg, value in ((UC_ARM_REG_SP, 0x7000FFF0), (UC_ARM_REG_LR, 0x70011001),
                               (UC_ARM_REG_CPSR, 0xD3)):
                uc.reg_write(reg, value)
            uc.emu_start(entry | 1, 0x70011000, count=10000)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70011000)

        call(0x58D004, (0x70000000, 0x70000100))
        self.assertEqual(struct.unpack('<HHB', uc.mem_read(0x70000000, 5)), (240, 400, 2))
        self.assertEqual(struct.unpack('<HHB', uc.mem_read(0x70000100, 5)), (176, 220, 2))
        # Execute the original window mapper; intercept only its register-queue interface.
        uc.mem_write(0x58DC4A3, b'\x0b')
        uc.mem_write(0x30FD87C, b'\x01')
        uc.mem_write(0x638FE4, struct.pack('<I', 0xE12FFF1E))
        writes = []

        def queue(machine, address, size, context):
            writes.append((machine.reg_read(UC_ARM_REG_R0), machine.reg_read(UC_ARM_REG_R1)))

        uc.hook_add(UC_HOOK_CODE, queue, begin=0x638FE4, end=0x638FE4)
        call(0x58D602, (0, 7, 0, 15))
        self.assertEqual(writes, [(0x13, 232), (0x14, 0), (0x15, 0), (0x16, 239),
                                  (0x17, 15), (0x18, 0), (0x19, 1)])


class MDDIListTests(unittest.TestCase):
    def test_client_write_capture_does_not_replace_read_hypothesis(self):
        host = MDDIHostRegisters(client_registers={0x12: 7})
        item = struct.pack('<HHHIIH', 1, 14, 4, 0x2100, 0, 0)
        item += struct.pack('<HHHHIH', 18, 0x92, 0, 1, 0x12, 0)
        memory = {0x2000: item, 0x2100: struct.pack('<I', 0x1234)}
        host.memory = (lambda address, size: memory[address][:size], None)
        host.write(0x808, 4, 0x2000)
        self.assertEqual(host.client_writes[0]['values'], [0x1234])
        self.assertEqual(host.client_writes[0]['register'], 0x12)
        self.assertEqual(host.client_registers[0x12], 7)

    def test_short_list_delay_applies_only_to_lists_without_video(self):
        host = MDDIHostRegisters()
        register_item = struct.pack('<HHHIIH', 0x11, 14, 0, 0, 0, 0) + struct.pack('<HHHHIH', 14, 0x92, 0, 1, 0x12, 0)
        video_item = struct.pack('<HHHIIH', 0x11, 26, 0, 0, 0, 0) + struct.pack('<HH', 26, 0x10) + bytes(22)
        memory = {0x2000: register_item, 0x3000: video_item}

        def read(address, size):
            base = max(b for b in memory if b <= address)
            return memory[base][address - base:address - base + size]
        host.memory = (read, None)
        with self.assertRaises(ValueError):
            host.set_short_list_delay(10)      # needs the list delay first
        host.set_list_delay(5000, lambda: 100)
        with self.assertRaises(ValueError):
            host.set_short_list_delay(6000)
        host.set_short_list_delay(200)
        host.write(0x808, 4, 0x2000)           # register packets only (disp_off command list)
        self.assertEqual(host.completion_due, 300)
        host.write(0x808, 4, 0x3000)           # video packet keeps the long delay
        self.assertEqual(host.completion_due, 5100)
        self.assertEqual(host.state()['short_list_delay_instructions'], 200)

    def test_list_delay_keeps_new_completion_after_isr_clear(self):
        host = MDDIHostRegisters()
        item = struct.pack('<HHHIIH', 0x11, 14, 0, 0, 0, 0) + struct.pack('<HHHHIH', 14, 0x92, 0, 1, 0x12, 0)
        host.memory = (lambda address, size: item[:size], None)
        clock = [100]
        host.set_list_delay(50, lambda: clock[0])
        host.write(0x808, 4, 0x2000)       # ISR starts the next list ...
        host.write(0x818, 4, 0x8000)       # ... then clears the completion it was handling
        self.assertEqual(host.int_status, 0)
        host.complete_due(149)
        self.assertEqual(host.int_status, 0)
        host.complete_due(150)
        self.assertEqual(host.int_status, host.INT_PRI_LINK_LIST_DONE)
        with self.assertRaises(ValueError):
            host.set_list_delay(0, lambda: 0)

    def test_list_delay_clears_previous_done_before_interrupt_unmask(self):
        host = MDDIHostRegisters()
        item = struct.pack('<HHHIIH', 0x11, 14, 0, 0, 0, 0) + struct.pack('<HHHHIH', 14, 0x92, 0, 1, 0x12, 0)
        host.memory = (lambda address, size: item[:size], None)
        host.int_status = host.INT_PRI_LINK_LIST_DONE | host.INT_REV_DATA_AVAIL
        host.set_list_delay(50, lambda: 100)
        self.assertTrue(MDDIHostRegisters().state()['link_list_completes_immediately'])
        # The observed ISR masks done, starts a list and unmasks without clearing INT.
        host.write(0x81C, 4, 0)
        host.write(0x808, 4, 0x2000)
        host.write(0x81C, 4, host.INT_PRI_LINK_LIST_DONE)
        self.assertEqual(host.read(0x818, 4), host.INT_REV_DATA_AVAIL)
        self.assertFalse(host.irq_pending())
        self.assertFalse(host.state()['link_list_completes_immediately'])
        self.assertEqual(host.state()['list_delay_instructions'], 50)
        self.assertEqual(host.state()['completion_due'], 150)
        host.complete_due(149)
        self.assertFalse(host.irq_pending())
        host.complete_due(150)
        self.assertTrue(host.irq_pending())
        self.assertIsNone(host.state()['completion_due'])
        self.assertEqual(host.int_status, host.INT_PRI_LINK_LIST_DONE | host.INT_REV_DATA_AVAIL)
        host.write(0x818, 4, host.INT_PRI_LINK_LIST_DONE)
        host.complete_due(151)
        self.assertFalse(host.irq_pending())

    def test_packed_next_pointer_reaches_second_packet(self):
        host = MDDIHostRegisters()
        first = struct.pack('<HHHIIH', 0, 26, 36, 0x12345678, 0x2100, 0)
        first += struct.pack('<HH', 62, 0x10) + b'\0'*22
        second = struct.pack('<HHHIIH', 0x11, 14, 0, 0, 0, 0)
        second += struct.pack('<HHHHIH', 14, 0x92, 0, 0x8001, 0xBB, 0)
        memory = {0x2000: first, 0x2100: second, 0x12345678: b'\xAB'*36}
        def read(address, size):
            for base, data in memory.items():
                if base <= address and address+size <= base+len(data):
                    return data[address-base:address-base+size]
            raise ValueError(f'Unmapped fixture {address:#x}')
        host.memory = (read, None)
        host.write(0x808, 4, 0x2000)
        self.assertEqual(host.pending_reads, [(0, 0xBB)])
        self.assertEqual([x['address'] for x in host.forward_items], [0x2000, 0x2100])
        self.assertEqual(host.forward_items[0]['data_ptr'], 0x12345678)
        self.assertEqual(host.forward_items[0]['data_count'], 36)
        self.assertEqual(host.video_packets[0]['payload'], 'ab'*36)


class VideoTests(unittest.TestCase):
    def test_full_canvas_keeps_uncaptured_area_transparent(self):
        header = struct.pack('<13H', 28, 0x10, 0, 0x4565, 0xC3, 0, 0, 0, 0, 0, 0, 1, 0)
        packet = dict(header=header.hex(), payload='ffff')
        width, height, rgba, metadata = assemble([packet], canvas_size=(240, 400))
        self.assertEqual((width, height, metadata['known_pixels']), (240, 400, 1))
        self.assertEqual(rgba[:4], b'\xff'*4)
        self.assertEqual(rgba[4:], b'\0'*(240*400*4-4))
        with self.assertRaises(ValueError):
            assemble([packet], canvas_size=(0, 0))

    def test_stream_continues_across_packets_and_wraps_after_window(self):
        header = struct.pack('<13H', 30, 0x10, 0, 0x4565, 0xE3, 0, 0, 3, 1, 3, 0, 2, 0)
        red = dict(header=header.hex(), payload=struct.pack('<2H', 0xF800, 0xF800).hex())
        blue = dict(header=header.hex(), payload=struct.pack('<2H', 0x001F, 0x001F).hex())
        width, height, rgba, metadata = assemble([red]*4+[blue])
        self.assertEqual((width, height, metadata['known_pixels']), (4, 2, 8))
        self.assertEqual(rgba[:8], bytes((255, 0, 0, 255))*2)
        self.assertEqual(rgba[8:16], bytes((0, 0, 255, 255))*2)
        mirrored = assemble([red]*4+[blue], flip_x=True)[2]
        self.assertEqual(mirrored[:8], bytes((0, 0, 255, 255))*2)

    def test_partial_window_and_packet_overwrite(self):
        header = struct.pack('<13H', 30, 0x10, 0, 0x4565, 0xC3, 0, 0, 2, 1, 1, 0, 2, 0)
        packet = dict(header=header.hex(), payload=struct.pack('<2H', 0xF800, 0x07E0).hex())
        width, height, rgba, metadata = assemble([packet])
        self.assertEqual((width, height, metadata['known_pixels']), (3, 2, 2))
        self.assertEqual(rgba[:4], b'\0'*4)
        self.assertEqual(rgba[4:12], bytes((255, 0, 0, 255, 0, 255, 0, 255)))
        packet['payload'] = struct.pack('<2H', 0x001F, 0xFFFF).hex()
        self.assertEqual(assemble([packet])[2][4:8], bytes((0, 0, 255, 255)))
        packet['payload'] = '00'
        with self.assertRaises(ValueError):
            decode_packet(packet)

    def test_rgb666_against_original_firmware_packer(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1,
                                       UC_ARM_REG_R2, UC_ARM_REG_SP, UC_ARM_REG_LR,
                                       UC_ARM_REG_CPSR, UC_ARM_REG_PC)
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            self.skipTest('Local S0189128 PDL required')
        firmware = Firmware(paths[0])
        if firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            self.skipTest('Different firmware')
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        uc.mem_map(0x1B7F000, 0x2000)
        uc.mem_map(0x70000000, 0x20000)
        uc.mem_map(0x058DC000, 0x1000)  # source-format flag +6 at 0x058DC4A0 stays 0: RGB565
        for segment in firmware.segments:
            lo, hi = max(segment.virtual, 0x1B7F000), min(segment.virtual+segment.file_size, 0x1B81000)
            if lo < hi:
                uc.mem_write(lo, firmware.data[segment.offset+lo-segment.virtual:
                                                segment.offset+hi-segment.virtual])
        words = [0xF800, 0x07E0, 0x001F, 0xFFFF, 0x1234, 0, 0xABCD, 0x5555]*2
        uc.mem_write(0x70001000, struct.pack('<16H', *words))
        for reg, value in ((UC_ARM_REG_R0, 0x70002000), (UC_ARM_REG_R1, 0x70001000),
                           (UC_ARM_REG_R2, 16), (UC_ARM_REG_SP, 0x7000FFF0),
                           (UC_ARM_REG_LR, 0x70011001), (UC_ARM_REG_CPSR, 0xD3)):
            uc.reg_write(reg, value)
        uc.emu_start(0x1B7F549, 0x70011000, count=100000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70011000)
        header = struct.pack('<13H', 62, 0x10, 0, 0x5666, 0xC3, 0, 0, 3, 3, 0, 0, 16, 0)
        packet = dict(header=header.hex(), payload=bytes(uc.mem_read(0x70002000, 36)).hex())
        pixels = decode_packet(packet)['pixels']
        for i, word in enumerate(words):
            expected = ((word >> 11)*2*255//63, ((word >> 5)&63)*255//63, (word&31)*2*255//63)
            self.assertEqual(pixels[i], (i%4, i//4, expected))
