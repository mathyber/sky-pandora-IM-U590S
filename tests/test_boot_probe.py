"""Integration regressions against the user's local, unmodified PDL.

No copyrighted firmware is bundled. Tests skip when the matching image is absent.
"""
from pathlib import Path
import unittest
from emulator.firmware import Firmware
from emulator.run import probe
from emulator.bootinfo import BootInfo
from emulator.bootstrap import configuration_table, progressive_boot_table, reset_boot_table, section_directory
import hashlib
import struct


class BootProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            raise unittest.SkipTest('Local S0189128 PDL is required')
        cls.firmware = Firmware(paths[0])
        if cls.firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            raise unittest.SkipTest('Different firmware revision')

    def test_guest_enables_mmu_before_missing_ram(self):
        result = probe(self.firmware, 100000, 30)
        self.assertEqual(result['stop'], 'unmapped_memory')
        self.assertEqual(result['unmapped']['address'], 0x130000)
        self.assertEqual(result['registers']['pc'], 0xF0004868)
        self.assertEqual(result['cp15']['translation_table'], 0x124000)
        self.assertTrue(result['cp15']['control'] & 1)
        self.assertTrue(result['payload_verified'])
        self.assertTrue(any(i['pc'] >= 0xF0000000 and i['physical'] < 0x200000
                            for i in result['trace_tail']))

    def test_explicit_ram_reaches_first_hardware_write(self):
        result = probe(self.firmware, 100000, 30, [(0x100000, 0x100000)])
        self.assertEqual(result['stop'], 'unmapped_memory')
        self.assertEqual(result['unmapped']['address'], 0x80000520)
        self.assertEqual(result['unmapped']['size'], 4)
        self.assertEqual(result['registers']['pc'], 0xF0012F88)
        self.assertTrue(result['cp15']['control'] & 1)

    def test_original_exception_handlers_reach_user_component(self):
        result = probe(self.firmware, 200000, 30, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True, slow_counter=True)
        self.assertEqual(result['stop'], 'unmapped_memory')
        self.assertEqual(result['unmapped']['address'], 0x0A860000)
        self.assertEqual(result['registers']['pc'], 0xB000ABA8)
        self.assertEqual(result['registers']['cpsr'] & 31, 0x10)
        self.assertEqual(result['instructions'], 111751)
        self.assertEqual(result['exceptions'][0]['fault_address'], 0xE0001F34)
        self.assertEqual(result['exceptions'][0]['vector'], 0xFFFF0010)
        self.assertTrue(any(event['number'] == 3 for event in result['exceptions']))
        self.assertTrue(any(event['number'] == 2 for event in result['exceptions']))
        self.assertEqual(result['interrupt_device']['enable'], [0, 8])
        self.assertEqual(result['interrupt_device']['timer_control'], 2)
        self.assertTrue(result['payload_verified'])

    def test_bootinfo_memory_starts_naming_quartz_and_amss(self):
        info = BootInfo(self.firmware)
        self.assertEqual(info.offset, 0x3169000)
        self.assertEqual(info.end, 0x316BA60)
        self.assertEqual(len(info.records), 474)
        self.assertIn((0x32E8000, 0x1000), info.ram_regions())
        result = probe(self.firmware, 2000000, 90, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x8000540C)
        self.assertEqual(result['unsupported_register']['value'], 1)
        self.assertEqual(result['registers']['pc'], 0x1B4DFE2)
        self.assertEqual([item['component'] for item in result['executed_entries'] if item['component']],
                         ['ig_naming', 'quartz_servers', 'AMSS'])
        self.assertGreater(sum(result['exception_counts'].values()), 128)
        self.assertEqual(len(result['exceptions']), 128)
        self.assertEqual(result['additional_ram_hypotheses'], [(0x100000, 0x100000)])
        self.assertTrue(result['payload_verified'])

    def test_watchdog_passes_to_original_missing_config_diagnostic(self):
        result = probe(self.firmware, 2000000, 90, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True, diagnostics=True)
        self.assertEqual(result['stop'], 'self_branch')
        self.assertEqual(result['registers']['pc'], 0x2DE71D4)
        self.assertEqual(result['instructions'], 1644221)
        self.assertEqual(result['slow_counter']['watchdog_kicks'], 3)
        messages = [item['text'] for event in result['guest_diagnostics'] for item in event['strings']]
        self.assertTrue(any('[ERROR_FATAL]' in value and 'boot_cfg_table.c 180' in value
                            and 'Shared segment for Config data not found' in value for value in messages))
        self.assertTrue(result['payload_verified'])

    def test_original_qcsbl_builds_configuration_from_config_section(self):
        sections = section_directory(self.firmware.data)
        self.assertEqual(len(sections), 9)
        self.assertEqual(sections['CONFIG']['offset'], 0xE720000)
        self.assertEqual(sections['QCSBL']['offset'], 0xE740000)
        self.assertEqual(sections['OEMSBL']['offset'], 0xE760000)
        table, metadata = configuration_table(self.firmware)
        self.assertEqual(len(table), 0x630)
        self.assertEqual(struct.unpack_from('<I', table)[0], 1)
        self.assertEqual(struct.unpack_from('<I', table, 0xDC)[0], 170)
        self.assertEqual(hashlib.sha256(table).hexdigest(),
                         '2336ca1c3ef4be5ca724bec2a22dcfd34caf9e3250690a84208427758a5ac51e')
        self.assertGreater(metadata['parser_instructions'], 1000)

    def test_original_qcsbl_builds_progressive_elf_metadata(self):
        table, metadata = progressive_boot_table(self.firmware)
        self.assertEqual(len(table), 0x8994)
        self.assertEqual(struct.unpack_from('<5I', table),
                         (0xEFBEADDE, 0x98765432, 5, 19, 0xF0000000))
        self.assertEqual(hashlib.sha256(table).hexdigest(),
                         '985e2d379d4f569dc9df3eae937329dc6d3966d908f569ed00ec06081c71a1b3')
        self.assertEqual(metadata['builder_instructions'], 489)
        for i, segment in enumerate(self.firmware.segments):
            fields = struct.unpack_from('<8I', table, 20+32*i)
            self.assertEqual(fields[:7], (segment.flags, segment.offset-self.firmware.base,
                             segment.virtual, segment.physical, segment.file_size,
                             segment.memory_size, segment.flags))

    def test_original_oemsbl_creates_cold_reset_segment(self):
        table, metadata = reset_boot_table(self.firmware)
        self.assertEqual(table, bytes(12))
        self.assertEqual(metadata['creator_entry'], 0x941C8)
        self.assertEqual(metadata['reset_register_reads'],
                         [dict(address=0x80005418, size=4, value=0)])
        self.assertGreater(metadata['preparation_instructions'], 100)

    def test_shared_config_removes_config_fatal_and_reaches_pboot_check(self):
        result = probe(self.firmware, 2000000, 90, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True)
        self.assertEqual(result['stop'], 'self_branch')
        self.assertEqual(result['registers']['pc'], 0x2DE71D4)
        self.assertEqual(result['instructions'], 1645992)
        self.assertEqual(result['boot_configuration']['segment'], 0x32DC018)
        self.assertEqual(result['boot_configuration']['lookup_status'], 0)
        messages = [item['text'] for event in result['guest_diagnostics'] for item in event['strings']]
        self.assertTrue(any('Progressive Boot Block not found in Shared Segment' in value for value in messages))
        self.assertFalse(any('Shared segment for Config data not found' in value for value in messages))
        self.assertTrue(result['payload_verified'])

    def test_progressive_block_passes_old_fatal_and_reaches_null_write(self):
        result = probe(self.firmware, 2500000, 120, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True)
        self.assertEqual(result['stop'], 'cpu_exception')
        self.assertEqual(result['instructions'], 2312936)
        self.assertEqual(result['registers']['pc'], 0x2B1F260)
        self.assertEqual(result['registers']['r1'], 0)
        self.assertEqual(result['trace_tail'][-1]['instruction'], 'str r0, [r1]')
        self.assertEqual(result['boot_configuration']['progressive_boot']['lookup_status'], 0)
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    def test_reset_segment_passes_null_write_and_reaches_new_hardware(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['instructions'], 3513961)
        self.assertEqual(result['registers']['pc'], 0x1E088FC)
        self.assertEqual(result['unsupported_register']['address'], 0x80000920)
        self.assertEqual(result['unsupported_register']['value'], 0)
        reset = result['boot_configuration']['reset_boot']
        self.assertEqual(reset['lookup_status'], 0)
        self.assertEqual(reset['runtime_pointer'], reset['payload_address'])
        self.assertEqual(reset['runtime_words'][0], 0xABCDEF01)
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])


if __name__ == '__main__':
    unittest.main()
