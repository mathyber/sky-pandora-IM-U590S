"""MDDI descriptor layout reconstructed from guest-generated lists."""
import struct
import unittest
from pathlib import Path

from emulator.devices import MDDIHostRegisters
from emulator.mddi_video import decode_packet, assemble
from emulator.firmware import Firmware


class MDDIListTests(unittest.TestCase):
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
