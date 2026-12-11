"""Integration regressions against the user's local, unmodified PDL.

No copyrighted firmware is bundled. Tests skip when the matching image is absent.
"""
import os
from pathlib import Path
import unittest
from emulator.firmware import Firmware
from emulator.run import probe
from emulator.display import DisplayTrace, DISPLAY_SITES
from emulator.bootinfo import BootInfo
from emulator.devices import (EarlyInterruptRegisters, SecondaryGPIORegisters, SecondaryPICRegisters, AuxiliaryClockInit, SlowCounter,
                              MemoryRefreshRegisters, ClockCGCRegisters, UnsupportedRegister, DMOVBusControl,
                              SSBIChannels, I2CControllerRegisters, UIMInitializationRegisters, pic_source_location, ExternalCoPorts)
from emulator.bootstrap import configuration_table, progressive_boot_table, reset_boot_table, section_directory
import hashlib
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_CPSR,
                               UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)


# Full boot runs take 1-2 minutes each; enable with SKY_SLOW_TESTS=1.
slow = unittest.skipUnless(os.environ.get('SKY_SLOW_TESTS') == '1',
                           'slow full-boot run; set SKY_SLOW_TESTS=1')


class BootProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = list(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
        if not paths:
            raise unittest.SkipTest('Local S0189128 PDL is required')
        cls.firmware = Firmware(paths[0])
        if cls.firmware.sha256 != '9175746281764279dbcebf778cdc296c3b30716c0c4682eb0a579c6fe97107a2':
            raise unittest.SkipTest('Different firmware revision')

    def test_gstmr_frame_irq_needs_pic_and_raw_status(self):
        for options in (dict(gstmr_frame_irq=19361), dict(gstmr_frame_irq=19361, early_irq=True),
                        dict(gstmr_frame_irq=0, early_irq=True, pic_raw_status=True)):
            with self.assertRaises(ValueError):
                probe(self.firmware, 24, 5, **options)
        result = probe(self.firmware, 24, 5, early_irq=True, pic_raw_status=True, gstmr_frame_irq=19361)
        self.assertEqual(result['gstmr_frame_irq']['requests'], 0)

    def test_idle_irq_probe_requires_exception_adapter_and_stays_armed_before_idle(self):
        for options in ({}, dict(early_irq=True), dict(exceptions=True)):
            with self.assertRaises(ValueError):
                probe(self.firmware, 24, 5, probe_idle_irq=True, **options)
        result = probe(self.firmware, 24, 5, early_irq=True, exceptions=True, probe_idle_irq=True)
        self.assertEqual(result['stop'], 'instruction_budget')
        self.assertEqual(result['idle_irq_probe']['events'], [])
        self.assertTrue(result['idle_irq_probe']['enabled'])
        self.assertFalse(result['idle_irq_probe']['pic_pending_modeled'])

    def test_sampled_trace_preserves_exception_execution_and_mmio(self):
        options = dict(early_irq=True, timer_setup=True, exceptions=True, slow_counter=True)
        full = probe(self.firmware, 200000, 30, [(0x100000, 0x100000)], **options)
        sampled = probe(self.firmware, 200000, 30, [(0x100000, 0x100000)], trace_every=1024, **options)
        for key in ('stop', 'instructions', 'registers', 'cp15', 'exceptions', 'exception_counts',
                    'mmio', 'payload_verified'):
            self.assertEqual(full[key], sampled[key], key)
        self.assertEqual(sampled['instructions'], 111751)
        self.assertEqual(sampled['unmapped'], full['unmapped'])
        self.assertTrue({2, 3, 4} <= {x['number'] for x in sampled['exceptions']})
        for value in (0, -1, 1.5):
            with self.assertRaises(ValueError):
                probe(self.firmware, 10, 5, trace_every=value)

    def test_external_co_profile_requires_mapping_and_records_initial_hypothesis(self):
        with self.assertRaises(ValueError):
            probe(self.firmware, 24, 5, co_registers={7: 0})
        result = probe(self.firmware, 24, 5, early_irq=True, co_registers={7: 0})
        self.assertEqual(result['external_co_ports']['initial_register_hypotheses'], {7: 0})
        self.assertEqual(result['external_co_ports']['writes'], 0)
        self.assertTrue(any('Unverified initial external Co bytes 0x7=0x0' in a for a in result['assumptions']))

    def test_explicit_and_repeated_idle_irq_probe_validates_hypotheses(self):
        for options in (dict(probe_idle_irq_source=-1), dict(probe_idle_irq_source=51),
                        dict(probe_idle_irq_count=0), dict(probe_idle_irq_count=65),
                        dict(probe_idle_irq_count=2, probe_idle_irq_spacing=10),
                        dict(probe_idle_irq_source=28, probe_idle_irq_count=2),
                        dict(probe_idle_irq_source=28, probe_idle_irq_count=2, probe_idle_irq_spacing=0),
                        dict(probe_idle_irq_spacing=1)):
            with self.assertRaises(ValueError):
                probe(self.firmware, 24, 5, early_irq=True, exceptions=True, probe_idle_irq=True, **options)
        with self.assertRaises(ValueError):
            probe(self.firmware, 24, 5, probe_idle_irq_source=28)
        result = probe(self.firmware, 24, 5, early_irq=True, exceptions=True, probe_idle_irq=True,
                       probe_idle_irq_source=28, probe_idle_irq_count=2, probe_idle_irq_spacing=32768)
        self.assertEqual(result['idle_irq_probe']['events'], [])
        self.assertTrue(result['idle_irq_probe']['pic_pending_modeled'])
        self.assertEqual(result['idle_irq_probe']['requested_count'], 2)

    def test_instruction_budget_reports_bounded_read_only_code_context(self):
        result = probe(self.firmware, 24, 5)
        self.assertEqual(result['stop'], 'instruction_budget')
        self.assertEqual(result['instructions'], 24)
        raw = result['stop_code_bytes']
        self.assertEqual(len(bytes.fromhex(raw['bytes'])), 192)
        self.assertEqual(raw['thumb'], bool(result['registers']['cpsr'] & 0x20))
        context = result['stop_code_context']
        self.assertTrue(any(i['pc'] == result['registers']['pc'] for i in context))
        self.assertLessEqual(sum(len(bytes.fromhex(i['bytes'])) for i in context), 192)

    def test_live_event_log_watches_and_stops_at_pc(self):
        import json, tempfile
        first = probe(self.firmware, 24, 5)
        target = first['trace_tail'][10]['pc']
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / 'events.jsonl'
            result = probe(self.firmware, 24, 5, watch_pcs={target: 'target'}, stop_at_pcs=[target],
                           event_log=str(log), progress_every=5)
            events = [json.loads(line) for line in log.read_text(encoding='utf-8').splitlines()]
        self.assertEqual(result['stop'], 'stop_at_pc')
        self.assertEqual(result['stop_at_pc'], target)
        self.assertLessEqual(result['instructions'], 11)
        kinds = [e['kind'] for e in events]
        self.assertIn('progress', kinds)
        self.assertEqual(kinds[-3:], ['pc', 'stop_at_pc', 'end'])
        self.assertEqual(events[-3]['label'], 'target')
        self.assertEqual(len(events[-3]['args']), 4)
        self.assertEqual(result['watch_hits'][hex(target)]['hits'], 1)

    def test_snapshot_resume_matches_uninterrupted_run(self):
        import tempfile
        ram = [(0x100000, 0x100000)]
        straight = probe(self.firmware, 100000, 30, ram)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'early.snap'
            taken = probe(self.firmware, 100000, 30, ram, snapshot_at=20000, snapshot_path=str(path))
            resumed = probe(self.firmware, 100000, 30, ram, resume_from=str(path))
            with self.assertRaises(ValueError):
                probe(self.firmware, 100000, 30, ram, watchdog=True, resume_from=str(path))
        self.assertEqual(taken['snapshot_saved']['instructions'], 20000)
        self.assertEqual(resumed['resumed_from']['instructions'], 20000)
        for result in (taken, resumed):
            self.assertEqual(result['stop'], straight['stop'])
            self.assertEqual(result['instructions'], straight['instructions'])
            self.assertEqual(result['registers'], straight['registers'])
            self.assertEqual(result['unmapped'], straight['unmapped'])

    def test_snapshot_request_list_saves_at_the_next_check(self):
        import tempfile
        ram = [(0x100000, 0x100000)]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'asked.snap'
            requests = [str(path)]
            taken = probe(self.firmware, 5000, 30, ram, snapshot_requests=requests)
            self.assertEqual(requests, [])
            self.assertTrue(path.exists())
            resumed = probe(self.firmware, 5000, 30, ram, resume_from=str(path))
        self.assertEqual(taken['snapshot_saved']['path'], str(path))
        self.assertEqual(resumed['resumed_from']['instructions'], taken['snapshot_saved']['instructions'])
        self.assertEqual(resumed['registers'], taken['registers'])

    def test_resume_applies_an_allowed_option_change(self):
        import tempfile
        first = probe(self.firmware, 24, 5)
        target = first['trace_tail'][10]['pc'] & ~1
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'early.snap'
            probe(self.firmware, 11, 5, function_returns={0x10: 0}, snapshot_at=4, snapshot_path=str(path))
            resumed = probe(self.firmware, 11, 5, function_returns={0x10: 0, target: 0x1234},
                            resume_from=str(path), resume_option_changes=('function_returns',))
        self.assertEqual(resumed['function_returns'][hex(target)], 1)

    def test_function_return_shortcut_skips_to_lr(self):
        first = probe(self.firmware, 24, 5)
        target = first['trace_tail'][10]['pc'] & ~1
        result = probe(self.firmware, 11, 5, function_returns={target: 0x1234})
        self.assertEqual(result['function_returns'], {hex(target): 1})
        self.assertTrue(any('fast-path' in item and hex(target) in item for item in result['assumptions']))
        self.assertNotEqual(result['registers']['pc'], target)
        with self.assertRaises(ValueError):
            probe(self.firmware, 1, 5, function_returns={target | 1: 0})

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

    @slow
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

    @slow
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

    def test_original_gpio_initializer_and_config_writer_use_indexed_port(self):
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        for address, size in ((0x1E08000, 0x2000), (0x30CE000, 0x1000),
                              (0x4634000, 0x1000), (0x200000, 0x2000)):
            uc.mem_map(address, size)
            for segment in self.firmware.segments:
                lo, hi = max(address, segment.virtual), min(address+size, segment.virtual+segment.file_size)
                if lo < hi:
                    uc.mem_write(lo, self.firmware.data[segment.offset+lo-segment.virtual:
                                                       segment.offset+hi-segment.virtual])
        device = EarlyInterruptRegisters(gpio_setup=True)
        secondary = SecondaryGPIORegisters()
        # Isolated routine has MMU off: map the original virtual MMIO operand.
        def write(engine, offset, size, value, user):
            device.write(offset, size, value)
        def secondary_write(engine, offset, size, value, user):
            secondary.write(offset, size, value)
        def reject_read(*_):
            raise AssertionError('GPIO initializer/writer unexpectedly reads hardware')
        uc.mmio_map(0xFAD00000, 0x1000, reject_read, None, write, None)
        uc.mmio_map(0xFAC04000, 0x1000, reject_read, None, secondary_write, None)
        def call(address, args=()):
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            for i, arg in enumerate(args):
                uc.reg_write(UC_ARM_REG_R0+i, arg)
            uc.reg_write(UC_ARM_REG_SP, 0x201000)
            uc.reg_write(UC_ARM_REG_LR, 0x202001)
            uc.emu_start(address | 1, 0x202000, count=1000)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x202000)
        call(0x1E08850)
        self.assertEqual(struct.unpack('<4I', uc.mem_read(0x4634820, 16)),
                         (0xFAD00920, 0xFAD00924, 0xFAC04430, 0xFAC04434))
        call(0x1E088F0, (5, 0, (2 << 17) | 5))
        call(0x1E088F0, (9, 0, (1 << 17) | 3))
        call(0x1E088F0, (40, 2, (1 << 17) | 6))
        self.assertEqual(device.state()['gpio_config']['config'], {5: 0x16, 9: 0x0D})
        self.assertEqual(secondary.state()['config'], {40: 0x19})

    def test_original_oemsbl_drive_setter_preserves_other_pin_fields(self):
        section = section_directory(self.firmware.data)['OEMSBL']
        raw = self.firmware.data[section['offset']:section['offset']+section['size']]
        code = b''.join(raw[i+0x800:i+0x20000] for i in range(0, len(raw), 0x20000))
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        for address, size in ((0x60000, 0x80000), (0xAA00000, 0x200000), (0x7FFF0000, 0x10000)):
            uc.mem_map(address, size)
        uc.mem_write(0x60000, code)
        device = EarlyInterruptRegisters(gpio_setup=True, gpio_drive_reset=7)
        def read(engine, offset, size, user):
            return device.read(offset, size)
        def write(engine, offset, size, value, user):
            device.write(offset, size, value)
        uc.mmio_map(device.base, device.size, read, None, write, None)
        def call(address, args=()):
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            for i, arg in enumerate(args):
                uc.reg_write(UC_ARM_REG_R0+i, arg)
            uc.reg_write(UC_ARM_REG_SP, 0x7FFFE000)
            uc.reg_write(UC_ARM_REG_LR, 0x7FFFF001)
            uc.emu_start(address | 1, 0x7FFFF000, count=10000)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x7FFFF000)
        call(0x86DA8)
        table = struct.unpack_from('<I', code, 0x87164-0x60000)[0]
        for i in range(14):
            self.assertEqual(struct.unpack('<2I', uc.mem_read(table+8*i, 8)),
                             (0x80000AAC+4*i, 0x77777777 if i < 13 else 0x7777))
        call(0x86F40, (7, 2))
        call(0x86F40, (107, 5))
        self.assertEqual(device.read(0xAAC, 4), 0x27777777)
        self.assertEqual(device.read(0xAE0, 4), 0x5777)

    def test_original_clock_misc_oemsbl_and_amss_mask_sequences(self):
        section = section_directory(self.firmware.data)['OEMSBL']
        raw = self.firmware.data[section['offset']:section['offset']+section['size']]
        code = b''.join(raw[i+0x800:i+0x20000] for i in range(0, len(raw), 0x20000))
        device = EarlyInterruptRegisters(clock_misc_reset=0x1FF)
        for thumb, begin, end, page, source, reg in (
                (False, 0x94388, 0x94398, 0x94000, code[0x34000:0x35000], 5),
                (True, 0x180FF06, 0x180FF10, 0x180F000, None, 4)):
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            if source is None:
                segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
                source = self.firmware.data[segment.offset+page-segment.virtual:
                                            segment.offset+page-segment.virtual+0x1000]
            uc.mem_write(page, source)
            def read(engine, offset, size, user):
                return device.read(offset, size)
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            base = 0xFAD00000 if thumb else 0x80000000
            uc.mmio_map(base, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+reg, base)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(begin | int(thumb), end, count=10)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
            self.assertEqual(device.read(0x14, 4), 0x1F5 if thumb else 0x1FD)

    def test_original_clock_boot_sequences_bound_initial_value_dependence(self):
        page = 0x180F000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        source = self.firmware.data[segment.offset+page-segment.virtual:
                                    segment.offset+page-segment.virtual+0x2000]
        for bits, old_word4 in ((0, 0), (0x160000, 0xDEADBEEF)):
            device = EarlyInterruptRegisters(clock_boot_bits=bits)
            device.write(4, 4, old_word4)
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x2000)
            uc.mem_write(page, source)
            def read(engine, offset, size, user):
                return device.read(offset, size)
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xFAD00000, 0x1000, read, None, write, None)
            auxiliary = AuxiliaryClockInit()
            def aux_read(engine, offset, size, user):
                auxiliary.read(offset, size)
                return old_word4  # prove the original ASR discards either value
            def aux_write(engine, offset, size, value, user):
                auxiliary.write(offset, size, value)
            uc.mmio_map(0xFB805000, 0x1000, aux_read, None, aux_write, None)
            uc.reg_write(UC_ARM_REG_R0+5, 0xFAD00000)
            uc.reg_write(UC_ARM_REG_R0+7, 0x160000)
            for begin, end in ((0x180FFD6, 0x180FFE0), (0x1810002, 0x1810008)):
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(begin | 1, end, count=10)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
            self.assertEqual(device.read(0, 4), 0x7FE9FFFF+bits)
            self.assertEqual(device.read(4, 4), 0x3FFFF)
            uc.reg_write(UC_ARM_REG_R0+2, 0xFB805000)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0x1810017, 0x181001C, count=3)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x181001C)
            self.assertEqual(auxiliary.state()['written_value'], 0xFFFFFFFF)
            uc.reg_write(UC_ARM_REG_R0+1, 0xFAD00140)
            uc.reg_write(UC_ARM_REG_R0+5, 1)
            device.write(0x158, 4, old_word4)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0x18100E3, 0x18100E6, count=2)
            self.assertEqual(device.read(0x158, 4), 1)

    def test_original_pll_getter_classifies_mode_bits_without_lock_status(self):
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        for page, size in ((0x56B000, 0x1000), (0x1A15000, 0x1000), (0x7FFF0000, 0x10000)):
            uc.mem_map(page, size)
            for segment in self.firmware.segments:
                lo, hi = max(page, segment.virtual), min(page+size, segment.virtual+segment.file_size)
                if lo < hi:
                    uc.mem_write(lo, self.firmware.data[segment.offset+lo-segment.virtual:
                                                       segment.offset+hi-segment.virtual])
        self.assertEqual(bytes(uc.mem_read(0x1A15864, 4)), bytes((4, 5, 7, 6)))
        device = EarlyInterruptRegisters()
        reads = []
        def read(engine, offset, size, user):
            reads.append(offset)
            return device.read(offset, size)
        def reject_write(*_):
            raise AssertionError('PLL getter unexpectedly writes hardware')
        uc.mmio_map(0xFAD00000, 0x1000, read, None, reject_write, None)
        for mode in range(16):
            for offset in (0x30, 0x4C, 0x68, 0x84):
                device.write(offset, 4, mode)
            for logical, physical in enumerate((0x30, 0x4C, 0x84, 0x68)):
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.reg_write(UC_ARM_REG_R0, logical)
                uc.reg_write(UC_ARM_REG_SP, 0x7FFFE000)
                uc.reg_write(UC_ARM_REG_LR, 0x7FFFF001)
                uc.emu_start(0x56B95F, 0x7FFFF000, count=100)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x7FFFF000)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 4 if mode == 7 else 0)
                self.assertEqual(reads[-1], physical)

    def test_display_trace_uses_verified_symbols_and_only_reads_registers(self):
        from types import SimpleNamespace
        with self.assertRaises(ValueError):
            DisplayTrace(SimpleNamespace(sha256='different'))
        trace = DisplayTrace(self.firmware, capacity=2)
        reads = []
        class ReadOnlyCPU:
            def reg_read(self, register):
                reads.append(register)
                return register+100
        cpu = ReadOnlyCPU()
        trace.observe(cpu, 0x1234, 1)
        self.assertFalse(reads)
        for i, address in enumerate(list(DISPLAY_SITES)[:3]):
            trace.observe(cpu, address, i+100)
        report = trace.summary()
        self.assertEqual(len(report['watched_sites']), 6)
        self.assertEqual(len(report['events']), 2)
        self.assertEqual(report['dropped_events'], 1)
        self.assertEqual(len(reads), 8)
        self.assertEqual(report['events'][0]['arguments']['r0'], UC_ARM_REG_R0+100)
        self.assertTrue(report['observation_only'])
        self.assertFalse(report['frame_captured'])

    def test_original_mclk_comparison_selects_switch_when_plan_differs(self):
        page = 0x180F000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for initial in (0, 0x1234):
            device = EarlyInterruptRegisters(mclk_initial_word=initial)
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            uc.mem_map(0x7FFF0000, 0x1000)
            uc.mem_write(0x7FFF0020, struct.pack('<I', 0x1234))
            def read(engine, offset, size, user):
                return device.read(offset, size)
            def reject_write(*_):
                raise AssertionError('MCLK comparison unexpectedly writes hardware')
            uc.mmio_map(0xFAD00000, 0x1000, read, None, reject_write, None)
            uc.reg_write(UC_ARM_REG_R0, 0xFAD00100)
            uc.reg_write(UC_ARM_REG_R0+4, 0x7FFF0000)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0x180F921, 0xFFFFFFFF, count=4)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x180F928 if initial == 0x1234 else 0x180F976)

    def test_original_amss_and_oemsbl_divider_masks_agree(self):
        section = section_directory(self.firmware.data)['OEMSBL']
        raw = self.firmware.data[section['offset']:section['offset']+section['size']]
        oem = b''.join(raw[i+0x800:i+0x20000] for i in range(0, len(raw), 0x20000))
        page = 0x180F000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        amss = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old in (0x15, 0xFFFFFFFF):
            for thumb in (True, False):
                device = EarlyInterruptRegisters(mclk_divider_bits=old & 0x3FFFFFC0)
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                code_page = page if thumb else 0x79000
                uc.mem_map(code_page, 0x1000)
                uc.mem_write(code_page, amss if thumb else oem[0x19000:0x1A000])
                uc.mem_map(0x7FFF0000, 0x1000)
                uc.mem_write(0x7FFF000C, struct.pack('<I', 0xA5A5002A))
                def read(engine, offset, size, user):
                    device.read(offset, size)
                    return old  # verify top/low discarded bits with original instructions
                def write(engine, offset, size, value, user):
                    device.write(offset, size, value)
                base = 0xFAD00000 if thumb else 0x80000000
                uc.mmio_map(base, 0x1000, read, None, write, None)
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                if thumb:
                    uc.reg_write(UC_ARM_REG_R0+1, base+0x100)
                    uc.reg_write(UC_ARM_REG_R0+4, 0x7FFF0000)
                    begin, end = 0x180FAFB, 0x180FB0A
                else:
                    uc.reg_write(UC_ARM_REG_R0+2, base)
                    uc.reg_write(UC_ARM_REG_R0+4, 0xA5A5002A)
                    begin, end = 0x79218, 0x7922C
                uc.emu_start(begin, end, count=10)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
                self.assertEqual(device.mclk.values[0x118], (old & 0x3FFFFFC0) | 0x2A)

    def test_original_aux_clock94_updates_preserve_the_documented_mask(self):
        page = 0x1810000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old in (0, 0xFFFFFFFF):
            device = AuxiliaryClockInit(old & 0x3FF3FFFF)
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            reads = []
            def read(engine, offset, size, user):
                value = device.read(offset, size)
                reads.append(offset)
                return old if len(reads) == 1 else value
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xFB805000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+7, 0xFB805080)
            for begin, end in ((0x1810110, 0x1810118), (0x1810128, 0x1810136)):
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(begin | 1, end, count=10)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
            self.assertEqual(reads, [0x94, 0x94])
            self.assertEqual(device.parameters[0x94], (old & 0x3FF3FFFF) | 0x40000)

    def test_original_aux_clock90_sequence_preserves_net_mask(self):
        page = 0x1810000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old in (0, 0xFFFFFFFF):
            device = AuxiliaryClockInit(control90_bits=old & 0x18FFFF)
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            reads, writes = [], []
            def read(engine, offset, size, user):
                value = device.read(offset, size)
                reads.append(offset)
                return old if len(reads) == 1 else value
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
                writes.append(value)
            uc.mmio_map(0xFB805000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+7, 0xFB805080)
            for begin, end in ((0x18102E2, 0x18102EA), (0x18102F6, 0x1810304),
                               (0x1810310, 0x1810316), (0x1810322, 0x181032A),
                               (0x1810336, 0x181033E)):
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(begin | 1, end, count=10)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
            expected = old & 0x3FFFFF
            expected_writes = [expected]
            expected = (expected & 0x5FFFFF) | 0x200000
            expected_writes.append(expected)
            for mask in (0x5FFFFF, 0x7BFFFF, 0x7CFFFF):
                expected &= mask
                expected_writes.append(expected)
            self.assertEqual(writes, expected_writes)
            self.assertEqual(device.parameters[0x90], old & 0x18FFFF)

    def test_original_auxiliary_control_enable_preserves_written_bits(self):
        page = 0x56D000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old in (0, 0xFFFFFFFF):
            device = AuxiliaryClockInit()
            device.read(0, 4)
            device.write(0, 4, 0xFFFFFFFF)
            device.read(0, 4, discarded_clear=True)
            device.write(0, 4, 0)
            device.write(0, 4, old)
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            def read(engine, offset, size, user):
                return device.read(offset, size)
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xFB805000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+5, 0xFB805000)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0x56D069, 0x56D070, count=4)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x56D070)
            self.assertEqual(device.value, old | 0x10)

    def test_original_aux_clock04_updates_keep_only_bits_zero_and_one(self):
        page = 0x56C000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x2000]
        fragments = ((0x56C128, 0x56C130, lambda v: v & 1), (0x56C13A, 0x56C142, lambda v: v & 1),
                     (0x56C5D8, 0x56C5E0, lambda v: v & 2), (0x56CE04, 0x56CE0E, lambda v: (v & 1) + 2),
                     (0x56CE18, 0x56CE22, lambda v: (v & 1) + 2), (0x56D31C, 0x56D326, lambda v: (v & 2) + 1))
        for old in (0, 1, 2, 3, 0xFFFFFFFC, 0xFFFFFFFF):
            for begin, end, expected in fragments:
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                uc.mem_map(page, 0x2000)
                uc.mem_write(page, code)
                writes = []
                def read(engine, offset, size, user):
                    self.assertEqual((offset, size), (4, 4))
                    return old
                def write(engine, offset, size, value, user):
                    writes.append((offset, size, value))
                uc.mmio_map(0xFB805000, 0x1000, read, None, write, None)
                uc.reg_write(UC_ARM_REG_R0+5, 0xFB805000)
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(begin | 1, end, count=6)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
                self.assertEqual(writes, [(4, 4, expected(old))])
                self.assertLessEqual(writes[0][2], 3)

    def test_original_clk_regime_init_shadow_store_and_status_branch(self):
        page = 0x1810000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old in (0, 1, 0xFFFFFFFF):
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            uc.mem_map(0x32A5000, 0x1000)
            uc.mem_map(0x100000, 0x1000)
            uc.mem_write(0x32A5E6C, struct.pack('<I', 0x100100))
            uc.mem_write(0x100108, struct.pack('<I', old))
            device = EarlyInterruptRegisters(clock_boot_bits=0)
            def read(engine, offset, size, user):
                return device.read(offset, size)
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xFAD00000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0x18105B3, 0x18105C2, count=8)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x18105C2)
            self.assertEqual(struct.unpack('<I', uc.mem_read(0x100108, 4))[0], old & ~1 & 0xFFFFFFFF)
            self.assertEqual(device.shadow_writes, {0x260: (old & ~1 & 0xFFFFFFFF, 1)})
        for status in (0, 1, 0xFFFFFFFE, 0xFFFFFFFF):
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            def status_read(engine, offset, size, user):
                self.assertEqual((offset, size), (0xA00, 4))
                return status
            uc.mmio_map(0xFAD00000, 0x1000, status_read, None, None, None)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0x18105CB, 0, count=4)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x18105D8 if status & 1 else 0x18105D2)

    def test_original_hw_misc_ctl_init_masks_and_discarded_load(self):
        page = 0x2DE7000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old in (0, 0x12345678, 0xFFFFFFFF):
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            writes = []
            def read(engine, offset, size, user):
                self.assertEqual(size, 4)
                return old
            def write(engine, offset, size, value, user):
                writes.append((offset, value))
            uc.mmio_map(0xFB805000, 0x1000, read, None, write, None)
            for loads, begin, end in ((0x2DE753A, 0x2DE7542, 0x2DE7550),
                                      (0x2DE7558, 0x2DE7560, 0x2DE756C)):
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(loads | 1, loads + 4, count=2)
                uc.emu_start(begin | 1, end, count=8)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0x2DE7579, 0x2DE7580, count=4)
            self.assertEqual(writes, [(0x808, (old & 0x00FFCD87) | 0x0F002248),
                                      (0x80C, (old & 0x30000000) | 0x0448107F),
                                      (0x830, 0x1A0)])

    def test_original_hw_version_int_maps_part_numbers_to_chip_codes(self):
        page = 0x220F000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        # Part number (bits 24:12) -> code in [0x032A5E68]; the chip-name table at 0x030F2C4C
        # gives MSM6290 code 5, MSM6280 4, QSC6270 3, MSM7200 6, MSM6245 1.
        for part, expected in ((0xC0, 5), (0xD0, 4), (0xD2, 3), (0x68, 2), (0xD4, 0), (0x1C3, 6), (0x125, 1)):
            word = 0x200000E1 | part << 12
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            uc.mem_map(0x032A5000, 0x1000)
            uc.mem_write(0x032A5E68, bytes([0xEE]))
            uc.mem_map(0x06E4A000, 0x1000)
            uc.mem_map(0x07000000, 0x1000)
            uc.mem_write(0x7000F00, struct.pack('<I', 0xE12FFF1E))
            reads = []
            def read(engine, offset, size, user):
                reads.append((offset, size))
                return word
            uc.mmio_map(0xFAD00000, 0x1000, read, None, None, None)
            uc.reg_write(UC_ARM_REG_SP, 0x7000800)
            uc.reg_write(UC_ARM_REG_LR, 0x7000F00)
            uc.reg_write(UC_ARM_REG_R0, 0x7000400)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0x220F0F5, 0x7000F00, count=200)
            self.assertEqual(uc.mem_read(0x032A5E68, 1)[0], expected)
            self.assertEqual(bytes(uc.mem_read(0x7000400, 2)), bytes([expected, 2]))
            self.assertEqual(reads, [(0xA40, 4)] * 2)

    def _ssbi_engine(self):
        page = 0xFC1000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x2000]
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        uc.mem_map(page, 0x2000)
        uc.mem_write(page, code)
        # Stubs for the original lock (0xFF5E4C/54) and delay (0xFF68AC) veneers.
        uc.mem_map(0xFF5000, 0x2000)
        uc.mem_write(0xFF5E4C, struct.pack('<II', 0xE3A00000, 0xE12FFF1E))
        uc.mem_write(0xFF5E54, struct.pack('<I', 0xE12FFF1E))
        uc.mem_write(0xFF68AC, struct.pack('<I', 0xE12FFF1E))
        uc.mem_map(0x7000000, 0x1000)
        uc.mem_write(0x7000F00, struct.pack('<I', 0xE12FFF1E))
        return uc

    def test_original_ssbi_channel_init_and_busy_poll(self):
        for argument, expected in ((0, 0x8015), (1, 0x8039)):
            uc = self._ssbi_engine()
            channels = SSBIChannels()
            other = []
            def read(engine, offset, size, user):
                return channels.read(offset, size, discarded=not channels.control)
            def write(engine, offset, size, value, user):
                channels.write(offset, size, value)
            def record(engine, offset, size, value, user):
                other.append((user + offset, value))
            def no_read(engine, offset, size, user):
                raise AssertionError(f'unexpected read {user + offset:#x}')
            uc.mmio_map(0xFAD05000, 0x1000, read, None, write, None)
            uc.mmio_map(0xFAD00000, 0x1000, no_read, 0x80000000, record, 0x80000000)
            uc.mmio_map(0xFB805000, 0x1000, no_read, 0x90005000, record, 0x90005000)
            uc.reg_write(UC_ARM_REG_SP, 0x7000800)
            uc.reg_write(UC_ARM_REG_LR, 0x7000F00)
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_R0+1, argument)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0xFC1EC5, 0x7000F00, count=400)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x7000F00)
            self.assertEqual(channels.control, {0: expected})
            self.assertEqual(channels.enable, {4: 1})
            self.assertEqual(channels.discarded_reads, 1)
            self.assertEqual(other, [(0x80000450, 0xF), (0x90005600, 0)])
        for busy, result, reads in ((0, 0, 1), (1, 1, 101)):
            uc = self._ssbi_engine()
            channels = SSBIChannels(busy)
            def busy_read(engine, offset, size, user):
                self.assertEqual(offset, 0x14)
                return channels.read(offset, size, busy_poll=True)
            uc.mmio_map(0xFAD05000, 0x1000, busy_read, None, None, None)
            uc.reg_write(UC_ARM_REG_SP, 0x7000800)
            uc.reg_write(UC_ARM_REG_LR, 0x7000F00)
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0xFC20EB, 0x7000F00, count=3000)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R0), result)
            self.assertEqual(channels.busy_reads, reads)
        for status, result, reads in ((0xF, 0, 1), (0x10, 1, 101)):
            uc = self._ssbi_engine()
            seen = []
            def done_read(engine, offset, size, user):
                seen.append(offset)
                return status
            uc.mmio_map(0xFAD00000, 0x1000, done_read, None, None, None)
            uc.reg_write(UC_ARM_REG_SP, 0x7000800)
            uc.reg_write(UC_ARM_REG_LR, 0x7000F00)
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0xFC2133, 0x7000F00, count=3000)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R0), result)
            self.assertEqual(seen, [0x494] * reads)
        # Channel word bit 4 (0x12 = channel 2, aux layout): done bit 1 << (2+2) in 0x90005614.
        for status, result, reads in ((0x10, 0, 1), (0xFF, 0, 1), (0x0F, 1, 101), (0x08, 1, 101)):
            uc = self._ssbi_engine()
            seen = []
            def aux_done_read(engine, offset, size, user):
                seen.append(offset)
                return status
            uc.mmio_map(0xFB805000, 0x1000, aux_done_read, None, None, None)
            uc.reg_write(UC_ARM_REG_SP, 0x7000800)
            uc.reg_write(UC_ARM_REG_LR, 0x7000F00)
            uc.reg_write(UC_ARM_REG_R0, 0x12)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0xFC2133, 0x7000F00, count=3000)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R0), result)
            self.assertEqual(seen, [0x614] * reads)

    def test_original_cgc_preserved_words_use_exact_masks(self):
        page = 0x180F000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old in (0, 0xFFFFFFFF):
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            banks = [ClockCGCRegisters(0x90000000, old), ClockCGCRegisters(0x90002000, old)]
            def read(engine, offset, size, device):
                return device.read(offset, size)
            def write(engine, offset, size, value, device):
                device.write(offset, size, value)
            for device in banks:
                uc.mmio_map(device.base+0x6B800000, 0x1000, read, device, write, device)
            uc.reg_write(UC_ARM_REG_R0+6, 2)
            cases = ((0xFB800480, ((0x180F2B0,0x180F2B8),(0x180F2C4,0x180F2CC),
                                   (0x180F2D8,0x180F2DE),(0x180F2EA,0x180F2F2))),
                     (0xFB800680, ((0x180F300,0x180F306),(0x180F312,0x180F31A),
                                   (0x180F326,0x180F32C),(0x180F338,0x180F340))),
                     (0xFB802400, ((0x180F39A,0x180F3A2),(0x180F3AE,0x180F3B6))),
                     (0xFB802500, ((0x180F3C4,0x180F3CC),(0x180F3D8,0x180F3E0))))
            for base, fragments in cases:
                uc.reg_write(UC_ARM_REG_R0+5, base)
                for begin, end in fragments:
                    uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                    uc.emu_start(begin | 1, end, count=8)
                    self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
            for device, mask in zip(banks, (0xFFFFFFFC, 0xFFFFFFFE)):
                self.assertEqual(set(device.values.values()), {old & mask})

    def test_original_cgc_init_overwrites_loaded_word_before_store(self):
        page = 0x180F000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old in (0, 0xFFFFFFFF):
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            writes = []
            def read(engine, offset, size, user):
                self.assertEqual((offset, size), (0xD08, 4))
                return old
            def write(engine, offset, size, value, user):
                writes.append((offset, size, value))
            uc.mmio_map(0xFB804000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+2, 0xFB804D00)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0x180F29B, 0x180F2A2, count=4)
            self.assertEqual(writes, [(0xD08, 4, 1)])
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x180F2A2)

    def test_original_auxiliary_clear_store_is_independent_of_loaded_word(self):
        page = 0x56C000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old in (0, 0xFFFFFFFF):
            for lock_state in (0, 3):
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                uc.mem_map(page, 0x1000)
                uc.mem_write(page, code)
                writes = []
                def read(engine, offset, size, user):
                    self.assertEqual((offset, size), (0, 4))
                    return old
                def write(engine, offset, size, value, user):
                    writes.append((offset, size, value))
                uc.mmio_map(0xFB805000, 0x1000, read, None, write, None)
                uc.reg_write(UC_ARM_REG_R0+5, 0xFB805000)
                uc.reg_write(UC_ARM_REG_R0+6, 0)
                uc.reg_write(UC_ARM_REG_R0, lock_state)
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                # Four original instructions: LDR, STR, CMP, conditional branch.
                uc.emu_start(0x56C72B, 0, count=4)
                self.assertEqual(writes, [(0, 4, 0)])
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC),
                                 0x56C732 if lock_state == 0 else 0x56C6FC)

    def test_original_clock_inversion_enable_and_disable_use_exact_masks(self):
        page = 0x180F000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old in (0, 0xFFFFFFFF):
            device = EarlyInterruptRegisters(clock_inversion_word=old)
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            def read(engine, offset, size, user):
                return device.read(offset, size)
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xFAD00000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+7, 0xFAD00100)
            for offset, literal, bit, on, off in (
                    (0x124, 0x180FA5C, 0x400000, (0x180F838, 0x180F844), (0x180F84E, 0x180F854)),
                    (0x128, 0x180FA58, 0x40, (0x180F81E, 0x180F826), (0x180F85E, 0x180F864))):
                mask = struct.unpack('<I', uc.mem_read(literal, 4))[0]
                self.assertEqual(mask, 0x3FBFFFFF if offset == 0x124 else 0x1FFFBF)
                uc.reg_write(UC_ARM_REG_R0+6, mask)
                for enable, (begin, end) in ((True, on), (False, off)):
                    uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                    uc.emu_start(begin | 1, end, count=10)
                    self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
                    self.assertEqual(device.read(offset, 4), (old & mask) | (bit if enable else 0))

    def test_original_timer_compare_assembly_calculation_retry_and_return(self):
        from unicorn import UC_HOOK_CODE
        page = 0x2EE9000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for desired, origin, minimum, initial in ((1000,0,6,0), (5,0,6,100),
                                                  (0x20,0xFFFFFF00,6,0xFFFFFFFE)):
            for bit in (0,1):
                count, counter_reads = [0], []
                device = SlowCounter(lambda: initial*16+count[0], instructions_per_tick=16,
                                     timer_write_status_bit0=bit)
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                uc.mem_map(page, 0x1000)
                uc.mem_write(page, code)
                uc.mem_map(0x70000000, 0x2000)
                uc.reg_write(UC_ARM_REG_SP, 0x70000FF0)
                uc.reg_write(UC_ARM_REG_LR, 0x70001001)
                uc.reg_write(UC_ARM_REG_R0, desired)
                uc.reg_write(UC_ARM_REG_R0+1, origin)
                uc.reg_write(UC_ARM_REG_R0+2, minimum)
                def instruction(engine, address, size, user):
                    count[0] += 1
                def read(engine, offset, size, user):
                    value = device.read(offset, size)
                    if offset == 0x408:
                        counter_reads.append(value)
                    else:
                        self.assertEqual((offset,engine.reg_read(UC_ARM_REG_PC)), (0x4C0,0x2EE94D8))
                    return value
                def write(engine, offset, size, value, user):
                    self.assertEqual((offset,engine.reg_read(UC_ARM_REG_PC)), (0x4C4,0x2EE94D6))
                    candidate = (counter_reads[-1] + minimum-origin) & 0xFFFFFFFF
                    expected = (max(candidate,(desired-origin) & 0xFFFFFFFF)+origin) & 0xFFFFFFFF
                    self.assertEqual(value, expected)
                    device.write(offset, size, value)
                uc.hook_add(UC_HOOK_CODE, instruction)
                uc.mmio_map(0xFAD05000, 0x1000, read, None, write, None)
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(0x2EE94C1, 0x70001000, count=200)
                timer = device.timer_compare
                if bit:
                    self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70001000)
                    self.assertEqual(uc.reg_read(UC_ARM_REG_R0), timer.value)
                    self.assertEqual((timer.writes,timer.status_reads), (1,1))
                else:
                    self.assertNotEqual(uc.reg_read(UC_ARM_REG_PC), 0x70001000)
                    self.assertGreater(timer.writes, 1)
                    self.assertGreater(timer.status_reads, 1)

    def test_original_dmov_channel_start_uses_only_top_five_status_bits(self):
        def image(address, size):
            segment = next(s for s in self.firmware.segments if s.virtual <= address < s.virtual+s.file_size)
            return self.firmware.data[segment.offset+address-segment.virtual:
                                      segment.offset+address-segment.virtual+size]
        physical_context = struct.unpack('<I', image(0x1E41A28, 4))[0]
        driver_context = struct.unpack('<I', image(0x14EB020, 4))[0]
        status_cases = (0,0x08000000,0x10000000,0x18000000,0x20000000,0x60000000,0xE0000000,0xE8000000)
        for channel, domain in ((0,0),(7,0),(7,3)):
            for status in status_cases:
                for low_bits in (0,0x07FFFFFF):
                    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                    uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                    for page in (0x14EA000,0x14EB000,0x160A000,0x2AFC000,0x1E41000):
                        uc.mem_map(page, 0x1000)
                        uc.mem_write(page, image(page, 0x1000))
                    uc.mem_map(physical_context & ~0xFFF, 0x2000)
                    uc.mem_write(physical_context, bytes([3]))
                    uc.mem_write(physical_context+4, struct.pack('<I', 8))
                    hardware = physical_context+0x78+channel*0x24
                    uc.mem_write(hardware+0x1C, struct.pack('<I', 0xFBC00280+4*channel))
                    uc.mem_write(driver_context+8, struct.pack('<I', 8))
                    software = driver_context+0x34+channel*0xB8
                    uc.mem_write(software, bytes([4]))
                    uc.mem_write(software+0xC, struct.pack("<I", domain))
                    uc.mem_write(software+0x38, struct.pack('<I', 0xFBC00200+4*channel+0x400*domain))
                    uc.mem_write(software+0x1C, struct.pack('<I', 0xFBC00040+4*channel+0x400*domain))
                    uc.mem_write(software+0x9C, struct.pack('<I', 1))
                    uc.mem_map(0x70000000, 0x3000)
                    device = DMOVBusControl(debug_bit0=0, start_status_bits=status)
                    def read(engine, offset, size, user):
                        pc = engine.reg_read(UC_ARM_REG_PC)
                        if pc == 0x14EAE32:
                            return device.read(offset, size, start_status_read=True) | low_bits
                        if pc == 0x14EAE86:
                            device.read(offset, size, discarded_start_fifo=True)
                            return 0xFFFFFFFF if low_bits else 0
                        self.assertEqual(pc, 0x1E41950)
                        return device.read(offset, size, debug_bit0_read=True)
                    def write(engine, offset, size, value, user):
                        self.assertEqual(engine.reg_read(UC_ARM_REG_PC), 0x1E4196C)
                        device.write(offset, size, value, debug_control=True)
                    uc.mmio_map(0xFBC00000, 0x1000, read, None, write, None)
                    uc.reg_write(UC_ARM_REG_R0, 0)
                    uc.reg_write(UC_ARM_REG_R0+1, channel)
                    uc.reg_write(UC_ARM_REG_SP, 0x70001FF0)
                    uc.reg_write(UC_ARM_REG_LR, 0x70002001)
                    uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                    uc.emu_start(0x14EAE03, 0x70002000, count=1000)
                    self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70002000)
                    success = not bool(status & 0x18000000)
                    self.assertEqual(uc.reg_read(UC_ARM_REG_R0), int(success))
                    self.assertEqual(bytes(uc.mem_read(software,1)), bytes([7 if success else 4]))
                    self.assertEqual(device.start_fifo_reads, (status >> 29) if success else 0)
                    self.assertEqual(device.start_drain_remaining, 0)
                    self.assertEqual(device.debug_command_writes, int(success))

    def test_original_dmov_channel_start_branch_checks_status_bits_27_and_28(self):
        page = 0x14EA000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for value in (0,0x08000000,0x10000000,0x18000000,0x07FFFFFF,0xE7FFFFFF):
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            uc.mem_map(0x70000000, 0x1000)
            def read(engine, offset, size, user):
                self.assertEqual((offset,size),(0x200,4))
                return value
            def write(engine, offset, size, data, user):
                self.fail('Status branch must not write MMIO')
            uc.mmio_map(0xFBC00000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0, 0xFBC00200)
            uc.reg_write(UC_ARM_REG_SP, 0x70000000)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0x14EAE33, 0, count=5)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x14EAE78 if value & 0x18000000 else 0x14EAE3C)
            self.assertEqual(struct.unpack('<I', uc.mem_read(0x70000004, 4))[0], value)

    def test_original_dmov_channel_config_priority_and_control_commands(self):
        def image(address, size):
            segment = next(s for s in self.firmware.segments if s.virtual <= address < s.virtual+s.file_size)
            return self.firmware.data[segment.offset+address-segment.virtual:
                                      segment.offset+address-segment.virtual+size]
        context = struct.unpack('<I', image(0x1E41A28, 4))[0]
        cases = ((0,7,0,0,0xC0), (1,0,0x1234,0,0xC0),
                 (2,15,0xFFFF,1 << 23,0), (3,3,1,1 << 21,0x40),
                 (0,4,2,1 << 22,0x80), (0,5,3,(1 << 21)|(1 << 22),0))
        for channel in (0,7):
            for mode, priority, count, flags, flag_bits in cases:
                device = DMOVBusControl(debug_bit0=0)
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                uc.mem_map(0x1E41000, 0x1000)
                uc.mem_write(0x1E41000, image(0x1E41000, 0x1000))
                uc.mem_map(context & ~0xFFF, 0x2000)
                uc.mem_write(context, bytes([3]))
                uc.mem_write(context+4, struct.pack('<I', 8))
                entry = context+0x78+channel*0x24
                uc.mem_write(entry+0x18, struct.pack('<I', 0xFBC00240+4*channel))
                uc.mem_write(entry+0x1C, struct.pack('<I', 0xFBC00280+4*channel))
                uc.mem_map(0x70000000, 0x3000)
                uc.mem_write(0x70000000, struct.pack('<4I', mode, priority, 1, count))
                uc.mem_write(0x7000002C, struct.pack('<I', flags))
                def read(engine, offset, size, user):
                    bit_test = engine.reg_read(UC_ARM_REG_PC) in (0x1E4182A, 0x1E41950)
                    return device.read(offset, size, debug_bit0_read=bit_test)
                def write(engine, offset, size, value, user):
                    pc = engine.reg_read(UC_ARM_REG_PC)
                    if pc in (0x1E41922,0x1E4196C):
                        device.write(offset, size, value, debug_control=True)
                    else:
                        self.assertIn(pc, (0x1E418BE,0x1E41906))
                        device.write(offset, size, value, channel_control=True)
                uc.mmio_map(0xFBC00000, 0x1000, read, None, write, None)
                def call(address, argument):
                    uc.reg_write(UC_ARM_REG_R0, 0)
                    uc.reg_write(UC_ARM_REG_R0+1, channel)
                    uc.reg_write(UC_ARM_REG_R0+2, argument)
                    uc.reg_write(UC_ARM_REG_SP, 0x70001FF0)
                    uc.reg_write(UC_ARM_REG_LR, 0x70002001)
                    uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                    uc.emu_start(address | 1, 0x70002000, count=250)
                    self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70002000)
                    self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 1)
                call(0x1E417EC, 0x70000000)
                expected = (count << 16) | 0x800 | (mode << 4) | priority | flag_bits
                offset = 0x240+4*channel
                self.assertEqual(device.channel_configuration[offset], expected)
                new_priority = (priority+1) & 15
                call(0x1E418C4, new_priority)
                self.assertEqual(device.channel_configuration[offset], (expected & ~15) | new_priority)
                call(0x1E4190C, 0)
                call(0x1E41928, 0)
                self.assertEqual(device.debug_commands, [dict(offset=0x280+4*channel,value=2),
                                                        dict(offset=0x280+4*channel,value=0)])

    def test_original_dmov_debug_branch_uses_only_bit_zero(self):
        page = 0x1E41000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for value in (2, 3, 0xFFFFFFFE, 0xFFFFFFFF):
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            uc.mem_map(0x70000000, 0x1000)
            uc.mem_write(0x7000001C, struct.pack('<I', 0xFBC00280))
            def read(engine, offset, size, user):
                self.assertEqual((offset,size), (0x280,4))
                return value
            def write(engine, offset, size, data, user):
                self.fail('Debug bit test must not write MMIO')
            uc.mmio_map(0xFBC00000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_R0+4, 0x70000000)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0x1E41829, 0, count=9)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x1E4183A if value & 1 else 0x1E41848)

    def test_original_dmov_channel_fixed_reads_do_not_pass_values_to_next_call(self):
        def image(address, size):
            segment = next(s for s in self.firmware.segments if s.virtual <= address < s.virtual+s.file_size)
            return self.firmware.data[segment.offset+address-segment.virtual:
                                      segment.offset+address-segment.virtual+size]
        for channel, domain in ((c,d) for c in (0,7) for d in range(4)):
            for returned_value in (0, 0xFFFFFFFF):
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                for page in (0x14EA000, 0xED9000):
                    uc.mem_map(page, 0x1000)
                    uc.mem_write(page, image(page, 0x1000))
                uc.mem_map(0x70000000, 0x3000)
                for helper, field, expected in ((0xED9E54,0x38,0xFBC00200+4*channel+0x400*domain),
                                                (0xED9DBE,0x1C,0xFBC00040+4*channel+0x400*domain)):
                    uc.reg_write(UC_ARM_REG_R0, 0)
                    uc.reg_write(UC_ARM_REG_R0+1, channel)
                    uc.reg_write(UC_ARM_REG_R0+2, domain)
                    uc.reg_write(UC_ARM_REG_LR, 0x70002001)
                    uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                    uc.emu_start(helper | 1, 0x70002000, count=30)
                    self.assertEqual(uc.reg_read(UC_ARM_REG_R0), expected)
                    uc.mem_write(0x70000000+field, struct.pack('<I', expected))
                device = DMOVBusControl()
                events = []
                def read(engine, offset, size, user):
                    pc = engine.reg_read(UC_ARM_REG_PC)
                    self.assertIn(pc, (0x14EAD7E,0x14EAD84))
                    kind = 'status' if pc == 0x14EAD7E else 'result'
                    device.read(offset, size, discarded_channel_read=kind)
                    events.append(offset)
                    return returned_value
                def write(engine, offset, size, value, user):
                    self.fail('Discarded-read fragment must not write MMIO')
                uc.mmio_map(0xFBC00000, 0x1000, read, None, write, None)
                uc.reg_write(UC_ARM_REG_R0+4, 0x70000000)
                uc.reg_write(UC_ARM_REG_R0+5, channel)
                uc.reg_write(UC_ARM_REG_R0+6, 0x70000100)
                uc.reg_write(UC_ARM_REG_R0+7, 0)
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(0x14EAD7D, 0x14EAD92, count=100)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x14EAD92)
                self.assertEqual(events, [0x200+4*channel+0x400*domain]+[0x40+4*channel+0x400*domain]*8)
                self.assertEqual([uc.reg_read(UC_ARM_REG_R0+i) for i in range(3)],
                                 [0,channel,0x70000100])
                self.assertEqual(device.channel_probe_remaining, 0)

    def test_original_dmov_device_configuration_pair_uses_software_parameters(self):
        page = 0x1E41000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for flags in (0, 0xFFFFFFFF, 0x12345678):
            device = DMOVBusControl()
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            uc.mem_map(0x70000000, 0x1000)
            uc.mem_write(0x70000008, struct.pack('<I', 8))
            uc.mem_write(0x70000024, struct.pack('<I', 0xFBC003D0))
            uc.mem_write(0x70000258, struct.pack('<I', flags))
            def read(engine, offset, size, user):
                return device.read(offset, size)
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xFBC00000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+4, 0x70000000)
            uc.reg_write(UC_ARM_REG_R0+7, 0x70000200)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0x1E41795, 0x1E417AE, count=20)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x1E417AE)
            self.assertEqual(device.device_init_commands, [0xFFFFFFFF, flags & 0xFFFFFE00])

    def test_original_dmov_ci_packing_validation_and_ignored_readback(self):
        def image(address, size):
            segment = next(s for s in self.firmware.segments if s.virtual <= address < s.virtual+s.file_size)
            return self.firmware.data[segment.offset+address-segment.virtual:
                                      segment.offset+address-segment.virtual+size]
        context = struct.unpack('<I', image(0x1E41B9C, 4))[0]
        cases = ((1,0,0xD0000000,8,0xCF000008),
                 (1,0x1000000,0x3000000,1,0x02010001),
                 (1,0x2000000,0x4000000,2,0x03020002),
                 (1,0xFE000000,0xFF000000,4,0xFEFE0004),
                 (0,3,2,0,0), (1,1,0xD0000000,8,None),
                 (1,0,0xD0000001,8,None), (1,0x2000000,0x1000000,8,None),
                 (1,0x1000000,0x1000000,8,None), (1,0,0xD0000000,3,None),
                 (1,0,0,8,None))
        for readback in (0, 0xFFFFFFFF):
            for case_index, (enabled, start, end, permission, expected) in enumerate(cases):
                index = case_index % 5
                device = DMOVBusControl()
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                for page in (0x1E41000, 0xED9000):
                    uc.mem_map(page, 0x1000)
                    uc.mem_write(page, image(page, 0x1000))
                uc.mem_map(context & ~0xFFF, 0x1000)
                uc.mem_map(0x70000000, 0x3000)
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_R0+1, index)
                uc.reg_write(UC_ARM_REG_LR, 0x70002001)
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(0xED9EC7, 0x70002000, count=20)
                address = uc.reg_read(UC_ARM_REG_R0)
                self.assertEqual(address, 0xFBC00390+4*index)
                uc.mem_write(context+0x3C+4*index, struct.pack('<I', address))
                uc.mem_write(0x70000000, struct.pack('<4I', enabled, start, end, permission))
                def read(engine, offset, size, user):
                    device.read(offset, size, discarded_ci_read=True)
                    return readback
                def write(engine, offset, size, value, user):
                    device.write(offset, size, value)
                uc.mmio_map(0xFBC00000, 0x1000, read, None, write, None)
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_R0+1, index)
                uc.reg_write(UC_ARM_REG_R0+2, 0x70000000)
                uc.reg_write(UC_ARM_REG_SP, 0x70001FF0)
                uc.reg_write(UC_ARM_REG_LR, 0x70002001)
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(0x1E41B35, 0x70002000, count=100)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70002000)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0), int(expected is not None))
                if expected is None:
                    self.assertEqual(device.ci_writes, 0)
                else:
                    self.assertEqual(device.ci_configuration, {0x390+4*index:expected})
                    self.assertEqual(device.ci_reads, int(expected != 0))

    def test_original_dmov_channel_address_helpers_and_initialization_loop(self):
        def image(address, size):
            segment = next(s for s in self.firmware.segments if s.virtual <= address < s.virtual+s.file_size)
            return self.firmware.data[segment.offset+address-segment.virtual:
                                      segment.offset+address-segment.virtual+size]
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        for page in (0x1E41000, 0xED9000):
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, image(page, 0x1000))
        uc.mem_map(0x70000000, 0x3000)
        context = 0x70000000
        uc.mem_write(context+4, struct.pack('<I', 8))
        for channel in range(8):
            for entry, offset, expected in ((0xED9E80,0x18,0xFBC00240+4*channel),
                                             (0xED9E90,0x1C,0xFBC00280+4*channel)):
                uc.reg_write(UC_ARM_REG_R0, 0)
                uc.reg_write(UC_ARM_REG_R0+1, channel)
                uc.reg_write(UC_ARM_REG_LR, 0x70002001)
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(entry | 1, 0x70002000, count=20)
                address = uc.reg_read(UC_ARM_REG_R0)
                self.assertEqual(address, expected)
                uc.mem_write(context+0x78+channel*0x24+offset, struct.pack('<I', address))
        device = DMOVBusControl()
        writes = []
        def read(engine, offset, size, user):
            return device.read(offset, size)
        def write(engine, offset, size, value, user):
            writes.append((offset,value))
            device.write(offset, size, value)
        uc.mmio_map(0xFBC00000, 0x1000, read, None, write, None)
        uc.reg_write(UC_ARM_REG_R0+4, context)
        uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
        uc.emu_start(0x1E41753, 0x1E4177A, count=200)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x1E4177A)
        expected = [(offset,value) for channel in range(8)
                    for offset,value in ((0x280+4*channel,2),(0x240+4*channel,0x8F))]
        self.assertEqual(writes, expected)
        self.assertEqual(device.channel_initialization_writes, 16)
        for channel in range(8):
            fields = uc.mem_read(context+0x78+channel*0x24+8, 8)
            self.assertEqual(struct.unpack('<2I', fields), (0,15))

    def test_original_dmov_mdm_initialization_preserves_exact_fields(self):
        page = 0xED9000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for clock_old, bus_old in ((0,0), (0xFFFFFFFF,0xFFFFFFFF), (0x12345678,0x89ABCDEF)):
            clock = AuxiliaryClockInit(dmov_clock_bits=clock_old & 0x3FC)
            bus = DMOVBusControl(bus_old & 0xFFFFFC00)
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            def read_clock(engine, offset, size, user):
                clock.read(offset, size)
                return clock_old
            def write_clock(engine, offset, size, value, user):
                clock.write(offset, size, value)
            def read_bus(engine, offset, size, user):
                bus.read(offset, size)
                return bus_old
            def write_bus(engine, offset, size, value, user):
                bus.write(offset, size, value)
            uc.mmio_map(0xFB805000, 0x1000, read_clock, None, write_clock, None)
            uc.mmio_map(0xFBC00000, 0x1000, read_bus, None, write_bus, None)
            for begin, end in ((0xED9D1E,0xED9D2C), (0xED9D38,0xED9D46)):
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(begin | 1, end, count=10)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
            self.assertEqual(clock.parameters[0x838], (clock_old & 0x3FC) + 3)
            self.assertEqual(bus.value, (bus_old & 0xFFFFFC00) | 0xC0)

    def test_original_clock_pulse_stores_do_not_depend_on_loaded_values(self):
        page = 0x56D000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old in (0, 0xFFFFFFFF):
            device = AuxiliaryClockInit()
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            self.assertEqual(bytes(uc.mem_read(0x56D536, 2)), bytes.fromhex('0127'))
            def read(engine, offset, size, user):
                device.read(offset, size, discarded_pulse=True)
                return old
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xFB805000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+4, 0xFB805000)
            uc.reg_write(UC_ARM_REG_R0+7, 1)
            for begin, end in ((0x56DD56,0x56DD5C), (0x56DD68,0x56DD6C)):
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(begin | 1, end, count=4)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
            self.assertEqual(device.pulse_commands, [1,0])
            self.assertEqual((device.pulse_reads, device.pulse_writes, device.pulse_phase), (2,2,0))

    def test_original_pic_clear_selects_alternate_ack_for_priority_eight(self):
        def image(address, size):
            segment = next(s for s in self.firmware.segments if s.virtual <= address < s.virtual+s.file_size)
            return self.firmware.data[segment.offset+address-segment.virtual:
                                      segment.offset+address-segment.virtual+size]
        for bank in (0, 1):
            for priority in (0, 8):
                device = EarlyInterruptRegisters()
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                for page in (0xE82000, 0x30CD000):
                    uc.mem_map(page, 0x1000)
                    uc.mem_write(page, image(page, 0x1000))
                writes = []
                def read(engine, offset, size, user):
                    return device.read(offset, size)
                def write(engine, offset, size, value, user):
                    writes.append((offset, value))
                    device.write(offset, size, value)
                uc.mmio_map(0xFAD00000, 0x1000, read, None, write, None)
                uc.reg_write(UC_ARM_REG_R0, 0x30CDD30)
                uc.reg_write(UC_ARM_REG_R0+1, 0x80000)
                uc.reg_write(UC_ARM_REG_R0+2, priority)
                uc.reg_write(UC_ARM_REG_R0+3, bank)
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(0xE82893, 0xE828AE, count=20)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0xE828AE)
                offset = (0x408 if priority == 8 else 0x400) + 4*bank
                self.assertEqual(writes, [(offset, 0x80000)])
                if priority == 8:
                    with self.assertRaises(UnsupportedRegister):
                        device.read(offset, 4)

    def test_original_maoint_init_programs_all_32_entries_with_real_lock_helpers(self):
        def image(address, size):
            segment = next(s for s in self.firmware.segments if s.virtual <= address < s.virtual+s.file_size)
            return self.firmware.data[segment.offset+address-segment.virtual:
                                      segment.offset+address-segment.virtual+size]
        table = image(0x30F63B0, 32*16)
        for old in (0, 0xFFFFFFFF):
            device = SlowCounter(lambda: 0, mao_irq_word=old)
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            for page in (0xBE4000, 0xBE5000, 0xCAE000, 0x967000, 0x30F6000):
                uc.mem_map(page, 0x1000)
                uc.mem_write(page, image(page, 0x1000))
            uc.mem_map(0x70000000, 0x3000)
            uc.mem_map(0xFF000000, 0x1000)
            # Original lock helper returns the nonzero byte at current context +0xA.
            uc.mem_write(0xFF000FF0, struct.pack('<I', 0x70002000))
            uc.mem_write(0x7000200A, bytes([3]))
            uc.reg_write(UC_ARM_REG_SP, 0x70000FF0)
            uc.reg_write(UC_ARM_REG_LR, 0x70001001)
            def read(engine, offset, size, user):
                return device.read(offset, size)
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xFAD05000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0xBE4D55, 0x70001000, count=10000)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70001000)
            values = {0x32C: old, 0x328: old}
            expected = []
            for i in range(32):
                mask = struct.unpack_from('<I', table, i*16+8)[0]
                self.assertEqual(mask, 1 << i)
                for offset, field in ((0x32C, 5), (0x328, 6)):
                    values[offset] = ((values[offset] & ~mask) |
                                      (mask if table[i*16+field] == 1 else 0))
                    expected.append(dict(offset=offset, value=values[offset]))
            expected.extend([dict(offset=0x324, value=0), dict(offset=0x320, value=0xFFFFFFFF)])
            self.assertEqual(device.mao_interrupt.history, expected)
            self.assertEqual(device.mao_interrupt.values, {0x328:0xFFFFFE07, 0x32C:0xFFDFF6FF, 0x324:0})
            self.assertEqual((device.mao_interrupt.reads, device.mao_interrupt.writes), (64, 66))
            self.assertEqual(device.mao_interrupt.last_clear_request, 0xFFFFFFFF)

    def test_original_mao_init_writes_six_constants_before_external_helper(self):
        page = 0xF3A000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        device = SlowCounter(lambda: 0)
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        uc.mem_map(page, 0x1000)
        uc.mem_write(page, code)
        uc.mem_map(0x70000000, 0x1000)
        uc.reg_write(UC_ARM_REG_SP, 0x70000FF0)
        def read(engine, offset, size, user):
            return device.read(offset, size)
        def write(engine, offset, size, value, user):
            device.write(offset, size, value)
        uc.mmio_map(0xFAD05000, 0x1000, read, None, write, None)
        uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
        uc.emu_start(0xF3AA15, 0xF3AA32, count=30)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0xF3AA32)
        self.assertEqual(device.mao_registers, {0x310:0x80, 0x338:0x38185F7F, 0x33C:0,
                                               0x36C:0, 0x344:1, 0x318:0x630008})
        self.assertEqual(device.mao_writes, 6)

    def test_original_gpio_interrupt_init_maps_all_pins_and_preserves_trigger_bits(self):
        def image(address, size):
            segment = next(s for s in self.firmware.segments if s.virtual <= address < s.virtual+s.file_size)
            return self.firmware.data[segment.offset+address-segment.virtual:
                                      segment.offset+address-segment.virtual+size]
        primary = EarlyInterruptRegisters(gpio_setup=True)
        secondary = SecondaryPICRegisters()
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        for page in (0x14C2000, 0x1608000, 0x1E08000, 0x30CD000):
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, image(page, 0x1000))
        uc.mem_map(0x4632000, 0x1000)
        uc.mem_map(0x70000000, 0x2000)
        uc.reg_write(UC_ARM_REG_SP, 0x70000FF0)
        uc.reg_write(UC_ARM_REG_LR, 0x70001001)
        uc.reg_write(UC_ARM_REG_R0, 0)
        def read(engine, offset, size, device):
            return device.read(offset, size)
        def write(engine, offset, size, value, device):
            device.write(offset, size, value)
        for device, virtual in ((primary, 0xFAD00000), (secondary, 0xFAC00000)):
            uc.mmio_map(virtual, 0x1000, read, device, write, device)
        uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
        uc.emu_start(0x14C27FB, 0x70001000, count=10000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70001000)
        groups = ((0,31,0), (32,38,0), (39,54,0), (55,66,0), (67,81,7), (82,107,0))
        for group, (first, last, shift) in enumerate(groups):
            for pin in range(first, last+1):
                entry = uc.mem_read(0x4632998+0x14+pin*12, 12)
                self.assertEqual(struct.unpack_from('<I', entry, 4)[0], group)
                self.assertEqual(struct.unpack_from('<I', entry, 8)[0], 1 << (pin-first+shift))
                self.assertEqual(entry[0], 0)
        self.assertEqual((primary.gpio_interrupt.writes, secondary.gpio_interrupt.writes), (16, 8))
        self.assertEqual(primary.gpio_interrupt.commands[0x590], (0xFFFFFFFF, 2))
        cases = ((0, primary, 0x5C8,0x5B4,1), (32,primary,0x5CC,0x5B8,1),
                 (39,secondary,0x5D0,0x5BC,1), (55,secondary,0x5D4,0x5C0,1),
                 (67,primary,0x5CC,0x5B8,128), (82,primary,0x5D8,0x5C4,1),
                 (107,primary,0x5D8,0x5C4,1 << 25))
        for pin, device, first, second, mask in cases:
            for mode in range(4):
                before = dict(device.gpio_interrupt.values)
                uc.reg_write(UC_ARM_REG_R0, pin)
                uc.reg_write(UC_ARM_REG_R0+1, mode)
                uc.reg_write(UC_ARM_REG_LR, 0x70001001)
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(0x14C2745, 0x70001000, count=100)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70001000)
                self.assertEqual(device.gpio_interrupt.values[first],
                                 before[first] | mask if mode in (2,3) else before[first] & ~mask)
                self.assertEqual(device.gpio_interrupt.values[second],
                                 before[second] | mask if mode in (0,2) else before[second] & ~mask)

    def test_original_pic_init_tail_programs_all_group_tables_and_priorities(self):
        def image(address, size):
            segment = next(s for s in self.firmware.segments if s.virtual <= address < s.virtual+s.file_size)
            return self.firmware.data[segment.offset+address-segment.virtual:
                                      segment.offset+address-segment.virtual+size]
        primary = EarlyInterruptRegisters()
        secondary = SecondaryPICRegisters()
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        for page in (0xE82000, 0x30CD000, 0x30CE000):
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, image(page, 0x1000))
        uc.mem_map(0x4633000, 0x1000)
        context = 0x46331B0
        for offset, value in ((8, 0xFAD004B0), (0x14, 51), (0x18, 0x30CDDA0),
                              (0x1C, 2), (0x20, 0x30CDD30), (0x2C, 8), (0x30, 0x30CE268)):
            uc.mem_write(context+offset, struct.pack('<I', value))
        events = []
        def read(engine, offset, size, device):
            return device.read(offset, size)
        def write(engine, offset, size, value, device):
            events.append((device.base+offset, value))
            device.write(offset, size, value)
        for device, virtual in ((primary, 0xFAD00000), (secondary, 0xFAC00000)):
            uc.mmio_map(virtual, 0x1000, read, device, write, device)
        uc.mem_map(0x70000000, 0x1000)
        uc.reg_write(UC_ARM_REG_SP, 0x70000FF0)
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_R0+4, 0)
        uc.reg_write(UC_ARM_REG_R0+6, context)
        uc.reg_write(UC_ARM_REG_R0+7, 0)
        uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
        uc.emu_start(0xE82EFF, 0xE82FC8, count=10000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0xE82FC8)
        # Six primary and two secondary group descriptors, then six L1 zero writes.
        self.assertEqual(len(events[:22]), 22)
        for i in range(8):
            self.assertEqual(events[2*i][1], 0)
            self.assertEqual(events[2*i+1][1], 0xFFFFFFFF)
        self.assertEqual([v for _, v in events[16:22]], [0]*6)
        self.assertEqual(len(primary.config), 51)
        self.assertEqual(set(primary.config), set(range(0x4B0, 0x57C, 4)))
        expected = [struct.unpack_from('<I', image(0x30CDDA0+24*i, 24), 8)[0] for i in range(51)]
        self.assertEqual([primary.config[0x4B0+4*i] for i in range(51)], expected)
        self.assertEqual(set(primary.pic_groups.acknowledgements), {0x424, 0x410, 0x420, 0x414, 0x41C, 0x418})
        self.assertEqual(set(secondary.groups.acknowledgements), {0x5EC, 0x574})

    def test_original_pic_level2_trigger_uses_firmware_tables_for_all_modes(self):
        def image(address, size):
            segment = next(s for s in self.firmware.segments if s.virtual <= address < s.virtual+s.file_size)
            return self.firmware.data[segment.offset+address-segment.virtual:
                                      segment.offset+address-segment.virtual+size]
        for old in (0, 0xFFFFFFFF):
            for mode, source in ((m, n) for m in range(4) for n in (0, 17, 27)):
                device = EarlyInterruptRegisters(pic_trigger_word=old)
                secondary = SecondaryPICRegisters(old)
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                for page in (0xE82000, 0x30CE000):
                    uc.mem_map(page, 0x1000)
                    uc.mem_write(page, image(page, 0x1000))
                uc.mem_map(0x4633000, 0x1000)
                # The two pointers installed by HAL_pic_PlatformInitEarly.
                uc.mem_write(0x46331B0+0x28, struct.pack('<I', 0x30CE3E8))
                uc.mem_write(0x46331B0+0x30, struct.pack('<I', 0x30CE268))
                uc.mem_map(0x70000000, 0x2000)
                uc.reg_write(UC_ARM_REG_SP, 0x70000FF0)
                uc.reg_write(UC_ARM_REG_LR, 0x70001001)
                uc.reg_write(UC_ARM_REG_R0, source)
                uc.reg_write(UC_ARM_REG_R0+1, mode)
                def read(engine, offset, size, user):
                    return device.read(offset, size)
                def write(engine, offset, size, value, user):
                    device.write(offset, size, value)
                uc.mmio_map(0xFAD00000, 0x1000, read, None, write, None)
                def secondary_read(engine, offset, size, user):
                    return secondary.read(offset, size)
                def secondary_write(engine, offset, size, value, user):
                    secondary.write(offset, size, value)
                uc.mmio_map(0xFAC00000, 0x1000, secondary_read, None, secondary_write, None)
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(0xE82AFD, 0x70001000, count=100)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70001000)
                target, first, second, mask = {
                    0: (device.pic_trigger, 0x468, 0x470, 4),
                    17: (secondary.trigger, 0x5F4, None, 1),
                    27: (secondary.trigger, 0x580, 0x57C, 2),
                }[source]
                self.assertEqual(target.values[first], old | mask if mode in (2, 3) else old & ~mask)
                if second is not None:
                    self.assertEqual(target.values[second], old | mask if mode in (0, 2) else old & ~mask)
                operations = 1 if second is None else 2
                self.assertEqual((target.reads, target.writes), (operations, operations))
                self.assertEqual(struct.unpack('<I', uc.mem_read(0x30CE3EC+source*16, 4))[0], mode)

    def test_original_pic_platform_init_sets_three_control_bits(self):
        page = 0x1B08000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old in (*range(8), 0xFFFFFFFF):
            device = EarlyInterruptRegisters(pic_control_bits=old & 6)
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            reads = []
            def read(engine, offset, size, user):
                value = device.read(offset, size)
                reads.append(value)
                return old if len(reads) == 1 else value
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xFAD00000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+4, 0xFAD00440)
            for begin, end in ((0x1B08AFA, 0x1B08B04), (0x1B08B10, 0x1B08B1A),
                               (0x1B08B26, 0x1B08B30)):
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(begin | 1, end, count=8)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
            first = (old & 6) + 1
            second = (first & 5) + 2
            self.assertEqual(device.pic_control.history, [first, second, 7])

    def test_original_external_co_data_read_uses_selected_byte_hypothesis(self):
        page = 0x27E0000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        device = ExternalCoPorts({7: 0xA5})
        device.write(4, 1, 7)
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        uc.mem_map(page, 0x1000)
        uc.mem_write(page, code)
        def read(engine, offset, size, user):
            return device.read(offset, size)
        def write(engine, offset, size, value, user):
            device.write(offset, size, value)
        uc.mmio_map(0xF9600000, 0x1000, read, None, write, None)
        uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
        uc.emu_start(0x27E05E1, 0x27E05E4, count=3)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x27E05E4)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0xA5)
        self.assertEqual(device.state()['read_log'], [dict(address=7, value=0xA5)])

    def test_original_external_co_writes_use_byte_address_and_data_ports(self):
        page = 0x27E1000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        device = ExternalCoPorts()
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        uc.mem_map(page, 0x1000)
        uc.mem_write(page, code)
        uc.mem_map(0x70000000, 0x1000)
        uc.reg_write(UC_ARM_REG_R0+4, 0x70000000)
        def read(engine, offset, size, user):
            return device.read(offset, size)
        def write(engine, offset, size, value, user):
            device.write(offset, size, value)
        uc.mmio_map(0xF9600000, 0x1000, read, None, write, None)
        for begin, end, value in ((0x27E16C4, 0x27E16CC, 7), (0x27E16E0, 0x27E16E8, 0x1A5)):
            uc.reg_write(UC_ARM_REG_R0+5, value)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(begin | 1, end, count=6)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
        self.assertEqual(device.state()['last_register_writes'], {7: 0xA5})
        self.assertEqual(device.writes, 2)

    def test_original_hal_vector_conversion_recognizes_empty_and_timer_vectors(self):
        def image(address, size):
            segment = next(s for s in self.firmware.segments if s.virtual <= address < s.virtual+s.file_size)
            return self.firmware.data[segment.offset+address-segment.virtual:
                                      segment.offset+address-segment.virtual+size]
        for vector, expected_irq, pending in ((0x3F, 0, False), (27, 34, True)):
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            for page, size in ((0xE82000, 0x1000), (0x030CD000, 0x2000)):
                uc.mem_map(page, size)
                uc.mem_write(page, image(page, size))
            uc.mem_map(0x04633000, 0x1000)
            uc.mem_write(0x046331B0+0x14, struct.pack('<II', 51, 0x030CDDA0))
            uc.mem_map(0x70000000, 0x2000)
            uc.mem_write(0x70000000, struct.pack('<I', 0xDEADBEEF))
            uc.reg_write(UC_ARM_REG_R0, vector)
            uc.reg_write(UC_ARM_REG_R0+1, 0x70000000)
            uc.reg_write(UC_ARM_REG_SP, 0x70000FF0)
            uc.reg_write(UC_ARM_REG_LR, 0x70001001)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0xE826E5, 0x70001000, count=30)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70001000)
            self.assertEqual(struct.unpack('<I', uc.mem_read(0x70000000, 4))[0], expected_irq)
            self.assertEqual(bool(uc.reg_read(UC_ARM_REG_R0)), pending)

    def test_original_hal_enables_amss_timer_logical_34_as_physical_irq_27(self):
        def image(address, size):
            segment = next(s for s in self.firmware.segments if s.virtual <= address < s.virtual+s.file_size)
            return self.firmware.data[segment.offset+address-segment.virtual:
                                      segment.offset+address-segment.virtual+size]
        # Original board descriptors: logical source 34 is entry 27, bank 1, bit 2.
        descriptor = struct.unpack('<6I', image(0x030CDDA0 + 27*24, 24))
        self.assertEqual((descriptor[0], descriptor[3], descriptor[4]), (34, 1, 4))
        device = EarlyInterruptRegisters()
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        uc.mem_map(0xE82000, 0x1000)
        uc.mem_write(0xE82000, image(0xE82000, 0x1000))
        uc.mem_map(0x030CD000, 0x2000)
        uc.mem_write(0x030CD000, image(0x030CD000, 0x2000))
        uc.mem_map(0x04633000, 0x1000)
        context = 0x046331B0
        uc.mem_write(context+0x18, struct.pack('<I', 0x030CDDA0))
        uc.mem_write(context+0x20, struct.pack('<I', 0x030CDD30))
        uc.mem_write(context+0x40+34*16+8, struct.pack('<II', 1, 27))
        uc.mem_map(0x70000000, 0x2000)
        uc.reg_write(UC_ARM_REG_SP, 0x70000FF0)
        uc.reg_write(UC_ARM_REG_LR, 0x70001001)
        uc.reg_write(UC_ARM_REG_R0, 34)
        def read(engine, offset, size, user):
            return device.read(offset, size)
        def write(engine, offset, size, value, user):
            device.write(offset, size, value)
        uc.mmio_map(0xFAD00000, 0x1000, read, None, write, None)
        uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
        uc.emu_start(0xE8277B, 0x70001000, count=100)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70001000)
        self.assertEqual(device.enable, [0, 4])

    def test_original_kernel_clock_update_adds_tick_with_64_bit_carry(self):
        page = 0xF0008000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        for old, step in ((0, 5000), ((7 << 32) | 0xFFFFFFFC, 5000), (0xFFFFFFFFFFFFFFFE, 5000)):
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(0xF0000000, 0x40000)
            uc.mem_write(page, code)
            uc.mem_write(0xF0000008, struct.pack('<I', 0xF0030000))
            uc.mem_write(0xF0030008, struct.pack('<I', 0xF0031000))
            uc.mem_write(0xF001E56C, struct.pack('<Q', old))
            uc.mem_write(0xF001E664, struct.pack('<I', step))
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0xF0008030, 0xF0008060, count=20)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0xF0008060)
            self.assertEqual(struct.unpack('<Q', uc.mem_read(0xF001E56C, 8))[0],
                             (old + step) & 0xFFFFFFFFFFFFFFFF)

    def test_original_kernel_pic_bank_mapping_and_acknowledgement(self):
        for source in (0, 24, 25, 28, 50):
            device = EarlyInterruptRegisters()
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(0xF0012000, 0x2000)
            for page in (0xF0012000, 0xF0013000):
                segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
                code = self.firmware.data[segment.offset+page-segment.virtual:
                                          segment.offset+page-segment.virtual+0x1000]
                uc.mem_write(page, code)
            uc.mem_map(0x70000000, 0x2000)
            uc.reg_write(UC_ARM_REG_R0+1, source)
            uc.reg_write(UC_ARM_REG_R0+2, 0x70000000)
            uc.reg_write(UC_ARM_REG_R0+3, 0x70000004)
            uc.reg_write(UC_ARM_REG_LR, 0x70001000)
            uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
            uc.emu_start(0xF0012FF8, 0x70001000, count=20)
            bank, bit = struct.unpack('<II', uc.mem_read(0x70000000, 8))
            self.assertEqual((bank, bit), pic_source_location(source))
            def read(engine, offset, size, user):
                return device.read(offset, size)
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xFAD00000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+1, source)
            uc.reg_write(UC_ARM_REG_SP, 0x70000FF0)
            uc.reg_write(UC_ARM_REG_LR, 0x70001000)
            uc.emu_start(0xF0013020, 0x70001000, count=50)
            self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x70001000)
            self.assertEqual(device.acknowledged, [1 << bit, 0] if bank == 0 else [0, 1 << bit])

    def test_original_uim_shadow_updates_and_command_sequence(self):
        for old in (0, 0xFFFFFFFF, 0xA5A51234):
            device = UIMInitializationRegisters()
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            for page in (0xC2E000, 0xC2C000):
                segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
                code = self.firmware.data[segment.offset+page-segment.virtual:
                                          segment.offset+page-segment.virtual+0x1000]
                uc.mem_map(page, 0x1000)
                uc.mem_write(page, code)
            uc.mem_map(0x70000000, 0x1000)
            uc.mem_write(0x70000000, struct.pack('<I', old))
            def read(engine, offset, size, user):
                return device.read(offset, size)
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xFAD04000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+5, 0x70000000)
            uc.reg_write(UC_ARM_REG_R0+7, 0xFAD04100)
            uc.reg_write(UC_ARM_REG_R0+6, 0xEF)
            for begin, end in ((0xC2E4B8, 0xC2E4C2), (0xC2E4CE, 0xC2E4D8),
                               (0xC2E4E4, 0xC2E4F6), (0xC2C19E, 0xC2C1C0)):
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(begin | 1, end, count=32)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
            first = old & ~0xEF
            second = first + 1
            third = (second & ~0xFF00) + 0x200
            self.assertEqual(device.history[:3], [dict(offset=0x13C, value=v)
                                                  for v in (first, second, third)])
            self.assertEqual(struct.unpack('<I', uc.mem_read(0x70000000, 4))[0], third)
            self.assertEqual(device.history[3:], [dict(offset=0x110, value=v)
                                                  for v in (2, 8, 0x30, 0x40, 0x80,
                                                            0x10, 0x10, 0x20, 0x20)])

    def test_original_i2c_init_and_control_bit_set_clear(self):
        page = 0x1831000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x2000]
        for old in (0, 0xFFFF, 0x1234):
            device = I2CControllerRegisters({8: old, 0xA: old})
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x2000)
            uc.mem_write(page, code)
            def read(engine, offset, size, user):
                return device.read(offset, size)
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xF9430000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+5, 0xF9430000)
            uc.reg_write(UC_ARM_REG_R0+4, 2)
            for begin, end in ((0x1831BFC, 0x1831C04), (0x1832134, 0x1832140),
                               (0x1832156, 0x1832162)):
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(begin | 1, end, count=10)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
            self.assertEqual(device.history, [dict(offset=0xA, value=old | 0x8000),
                                              dict(offset=8, value=old | 0x8000),
                                              dict(offset=8, value=old & 0x7FFF)])

    def test_original_i2c_setup_path_clock_fields_and_full_write(self):
        page = 0x1830000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        self.assertEqual(struct.unpack_from('<I', code, 0xEBC)[0], 0xFAD00A40)
        for high_ratio in (0, 1, 4, 8, 100):
            for low_ratio in (0, 3, 6, 51, 258, 259):
                device = EarlyInterruptRegisters()
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                uc.mem_map(page, 0x1000)
                uc.mem_write(page, code)
                def read(engine, offset, size, user):
                    return device.read(offset, size)
                def write(engine, offset, size, value, user):
                    device.write(offset, size, value)
                uc.mmio_map(0xFAD00000, 0x1000, read, None, write, None)
                for begin, end, ratio in ((0x1830C1C, 0x1830C32, high_ratio),
                                           (0x1830C3A, 0x1830C54, low_ratio)):
                    uc.reg_write(UC_ARM_REG_R0, ratio)
                    uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                    uc.emu_start(begin | 1, end, count=20)
                    self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
                # Unsigned subtraction before clamping matters for ratio 0.
                high = min(7, max(3, (high_ratio-1) & 0xFFFFFFFF))
                low = min(255, max(3, (low_ratio-3) & 0xFFFFFFFF))
                self.assertEqual(device.i2c_clock_history, [(high << 8) | low])

    def test_original_clock_reset_pulse_applies_exact_firmware_mask(self):
        page = 0x56D000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        code = self.firmware.data[segment.offset+page-segment.virtual:
                                  segment.offset+page-segment.virtual+0x1000]
        self.assertEqual(struct.unpack_from('<I', code, 0xBF0)[0], 0x1FFF7FFF)
        for old in (0, 0xFFFFFFFF, 0xA5A51234):
            device = EarlyInterruptRegisters(clock_reset_word=old)
            uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            uc.ctl_set_cpu_model(UC_CPU_ARM_926)
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, code)
            def read(engine, offset, size, user):
                return device.read(offset, size)
            def write(engine, offset, size, value, user):
                device.write(offset, size, value)
            uc.mmio_map(0xFAD00000, 0x1000, read, None, write, None)
            uc.reg_write(UC_ARM_REG_R0+5, 0xFAD00000)
            uc.reg_write(UC_ARM_REG_R0+6, 0x8000)
            for begin, end in ((0x56D876, 0x56D880), (0x56D88C, 0x56D892)):
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
                uc.emu_start(begin | 1, end, count=8)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), end)
            self.assertEqual(device.clock_reset.history, [(old & 0x1FFF7FFF) | 0x8000, old & 0x1FFF7FFF])
            self.assertEqual((device.clock_reset.reads, device.clock_reset.writes), (2, 2))

    @slow
    def test_timer_series_keeps_running_after_mddi_device_irqs(self):
        # The experimental probe counts only its own requests; MDDI IRQs share the PIC model.
        result = probe(self.firmware, 4600000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0})
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x80000940)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['registers']['pc'], 0x1830D9E)
        self.assertEqual(result['instructions'], 4492916)
        self.assertEqual(len(result['idle_irq_probe']['events']), 7)
        self.assertEqual(result['interrupt_device']['mddi_host']['irqs_delivered'], 2)
        self.assertTrue(result['payload_verified'])

    @slow
    def test_pdl_payloads_pass_erased_resource_header_failure(self):
        result = probe(self.firmware, 24000000, 1200, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1, nand_controller=True, nand_select_word=2,
                       nand_registers={0x31C: 0, 0x328: 0, 0x330: 0, 0x320: 0xADBC}, nand_mibib_from_pdl=True, nand_pdl_payloads=True)
        self.assertEqual(result['stop'], 'instruction_budget')
        self.assertEqual(result['instructions'], 24000000)
        self.assertEqual(result['registers']['pc'], 0x2E5663C)
        nand = result['nand_controller']
        self.assertTrue(nand['image']['pdl_payloads_loaded'])
        self.assertEqual(len(nand['image']['pdl_payloads']), 8)
        self.assertEqual((nand['erase_count'], nand['program_count'], nand['sector_read_count']),
                         (27, 1432, 1304))
        self.assertTrue(result['memory_fill_tail'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_idle_i2c_master_and_accel_bus_reach_nv_rebuild_and_qdsp(self):
        result = probe(self.firmware, 150000000, 3000, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0, 2: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1, nand_controller=True, nand_select_word=2,
                       nand_registers={0x31C: 0, 0x328: 0, 0x330: 0, 0x320: 0xADBC}, nand_mibib_from_pdl=True, nand_pdl_payloads=True,
                       i2c_status_word=0, trace_every=1024)
        self.assertEqual(result['stop'], 'unmapped_memory')
        self.assertEqual(result['instructions'], 87243372)
        unmapped = result['unmapped']
        self.assertEqual((unmapped['address'], unmapped['pc'], unmapped['value']), (0x70C00000, 0x23EF86, 1))
        self.assertEqual(unmapped['instruction']['instruction'], 'str r0, [r1]')
        master = result['interrupt_device']['i2c_master_writes']
        self.assertEqual([(t['address'], t['bytes']) for t in master['transactions']],
                         [(0x48, [0x90, b]) for b in (0xDE, 0x0B, 0x27, 0xF0, 0xE0)])
        self.assertEqual(master['open_transaction']['bytes'], [0x91] * 6)
        bus5 = result['secondary_gpio']['bus5_i2c_trace']['transactions']
        self.assertEqual([x['bytes'] for x in bus5[1:4]], [[0x70, 0x80], [0x71, 0], [0x70, 0x81]])
        self.assertEqual(len(bus5), 19)
        self.assertEqual(result['interrupt_device']['mddi_host']['video_packet_count'], 2668)
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_qdsp_download_completes_and_boot_reaches_rf_pa(self):
        result = probe(self.firmware, 300000000, 3000, [(0x100000, 0x100000), (0x70000000, 0xC00000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0, 2: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1, nand_controller=True, nand_select_word=2,
                       nand_registers={0x31C: 0, 0x328: 0, 0x330: 0, 0x320: 0xADBC}, nand_mibib_from_pdl=True, nand_pdl_payloads=True,
                       i2c_status_word=0, qdsp_control=True, trace_every=1024)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['instructions'], 133983490)
        stop = result['unsupported_register']
        self.assertEqual((stop['operation'], stop['address'], stop['pc']), ('read', 0x9000509C, 0x1EB31FA))
        self.assertEqual(result['qdsp_control']['writes'], [(0, 1), (0x10, 0x3FB), (0, 0)])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_pmic_model4_usb_vreg_and_reset_word_run_past_usb_init(self):
        result = probe(self.firmware, 100000000, 3000, [(0x100000, 0x100000), (0x70000000, 0xC00000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0x30}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0, 2: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1, nand_controller=True, nand_select_word=2,
                       nand_registers={0x31C: 0, 0x328: 0, 0x330: 0, 0x320: 0xADBC}, nand_mibib_from_pdl=True, nand_pdl_payloads=True,
                       i2c_status_word=0, qdsp_control=True, mdsp_clocks_off=1, clock_reset_c_word=0,
                       trace_every=1024)
        self.assertEqual(result['stop'], 'instruction_budget')
        self.assertEqual(result['instructions'], 100000000)
        self.assertEqual(result['interrupt_device']['clock_reset_c']['write_history'], [0x8000, 0x8000])
        self.assertEqual(result['interrupt_device']['mddi_host']['video_packet_count'], 2668)
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_sdcc_initialization_passes_before_qdsp_ready_timeout(self):
        result = probe(self.firmware, 200000000, 3000, [(0x100000, 0x100000), (0x70000000, 0xC00000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0x30}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0, 2: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1, nand_controller=True, nand_select_word=2,
                       nand_registers={0x31C: 0, 0x328: 0, 0x330: 0, 0x320: 0xADBC}, nand_mibib_from_pdl=True, nand_pdl_payloads=True,
                       i2c_status_word=0, qdsp_control=True, mdsp_clocks_off=1, clock_reset_c_word=0, timer_irq=True, sdcc_controller=True,
                       trace_every=1024)
        self.assertEqual(result['stop'], 'self_branch')
        self.assertEqual(result['instructions'], 89655296)
        self.assertEqual(result['registers']['pc'], 0x2DE71D4)
        writes = result['sdcc_controller']['first_writes']
        self.assertEqual([(x['offset'], x['value']) for x in writes],
                         [(0x0C, 0), (0x2C, 0), (0x38, 0x18007FF), (4, 0),
                          (0x38, 0x400000), (0x3C, 0), (0x40, 0)])
        messages = [x['text'] for d in result['guest_diagnostics'] for x in d['strings']]
        self.assertTrue(any('QDSP downloader did not initialize!' in text for text in messages))
        self.assertTrue(result['payload_verified'])

    @slow
    def test_compare_timer_irq_and_udf_traps_reach_sdcc_init(self):
        result = probe(self.firmware, 200000000, 3000, [(0x100000, 0x100000), (0x70000000, 0xC00000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0x30}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0, 2: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1, nand_controller=True, nand_select_word=2,
                       nand_registers={0x31C: 0, 0x328: 0, 0x330: 0, 0x320: 0xADBC}, nand_mibib_from_pdl=True, nand_pdl_payloads=True,
                       i2c_status_word=0, qdsp_control=True, mdsp_clocks_off=1, clock_reset_c_word=0, timer_irq=True,
                       trace_every=1024)
        self.assertEqual(result['stop'], 'unmapped_memory')
        self.assertEqual(result['instructions'], 87755942)
        unmapped = result['unmapped']
        self.assertEqual((unmapped['address'], unmapped['pc'], unmapped['value']), (0x5000000C, 0x11A2ECA, 0))
        self.assertEqual((result['timer_irq']['requests'], result['timer_irq']['entries']), (249, 261))
        traps = result['undefined_instruction_traps']
        self.assertEqual(len(traps), 12)
        self.assertEqual((traps[0]['pc'], traps[0]['instruction']), (0x967AEC, 'f5a5ffe7'))  # udf #0xfa55
        self.assertEqual(result['interrupt_device']['mddi_host']['video_packet_count'], 2668)
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_main_panel_boot_reaches_cross_subpage_memory_fill_guard(self):
        result = probe(self.firmware, 24000000, 1200, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1, nand_controller=True, nand_select_word=2,
                       nand_registers={0x31C: 0, 0x328: 0, 0x330: 0, 0x320: 0xADBC}, nand_mibib_from_pdl=True)
        self.assertEqual(result['stop'], 'cpu_exception')
        self.assertEqual(result['instructions'], 22715854)
        self.assertEqual(result['registers']['pc'], 0x18D34C8)
        self.assertEqual(result['registers']['r1'], 0xFFFC19FC)
        self.assertIn('Multiple transfer crosses a permission subpage', result['exception_adapter_error'])
        nand = result['nand_controller']
        self.assertEqual((nand['erase_count'], nand['program_count']), (27, 1432))
        host = result['interrupt_device']['mddi_host']
        self.assertEqual(host['video_packet_count'], 1722)
        self.assertEqual(max(struct.unpack('<13H', bytes.fromhex(x['header']))[8]
                             for x in host['video_packets']), 31)
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_writable_nand_reaches_display_updates(self):
        result = probe(self.firmware, 15000000, 900, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1, nand_controller=True, nand_select_word=2,
                       nand_registers={0x31C: 0, 0x328: 0, 0x330: 0, 0x320: 0xADBC}, nand_mibib_from_pdl=True)
        self.assertEqual(result['stop'], 'instruction_budget')
        self.assertEqual(result['instructions'], 15000000)
        self.assertEqual(result['registers']['pc'], 0x1826008)
        nand = result['nand_controller']
        self.assertEqual(nand['first_erased_blocks'][0], 0x35)
        self.assertEqual((nand['erase_count'], nand['program_count']), (24, 544))
        updates = [x for x in result['display_trace']['events'] if x['name'] == 'disp_oem_update']
        self.assertTrue(updates)
        self.assertEqual(updates[0]['instruction_count'], 10065510)
        host = result['interrupt_device']['mddi_host']
        self.assertEqual(host['irqs_delivered'], 574)
        self.assertTrue(host['video_packets'])
        self.assertGreaterEqual(host['video_packet_count'], len(host['video_packets']))
        self.assertTrue(any(bytes.fromhex(x['raw'])[18:20] == b'\x10\x00'
                            for x in host['forward_items']))
        self.assertFalse(result['display_trace']['frame_captured'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])
        transactions = result['interrupt_device']['led_i2c_trace']['transactions']
        self.assertEqual([x['bytes'] for x in transactions[:6]],
                         [[0xE8, 1, 0], [0xE8, 2, 1], [0xE8, 1, 0],
                          [0xE8, 9, 2], [0xE8, 2, 0], [0xE8, 3, 0]])

    @slow
    def test_erased_nand_has_no_partition_table_and_fs_fails(self):
        result = probe(self.firmware, 9500000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1, nand_controller=True, nand_select_word=2,
                       nand_registers={0x31C: 0, 0x328: 0, 0x330: 0, 0x320: 0xADBC}, nand_erased=True)
        # No MIBIB on an erased array: flash_access_load_part_tbl fails and AMSS resets.
        self.assertEqual(result['stop'], 'self_branch')
        self.assertEqual(result['registers']['pc'], 0x2DE71D4)  # hw_sw_reset
        self.assertEqual(result['instructions'], 9320263)
        texts = [x['text'] for d in result['guest_diagnostics'] for x in d['strings']]
        self.assertTrue(any('flash_access_load_part_tbl : partiton read error' in t for t in texts))
        nand = result['nand_controller']
        self.assertEqual((nand['word_read_count'], nand['sector_read_count']), (8242, 100))
        self.assertTrue(result['payload_verified'])

    @slow
    def test_hynix_nand_id_passes_controller_probe(self):
        result = probe(self.firmware, 5300000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1, nand_controller=True, nand_select_word=2,
                       nand_registers={0x31C: 0, 0x328: 0, 0x330: 0, 0x320: 0xADBC})
        self.assertEqual(result['stop'], 'unsupported_register')
        stop = result['unsupported_register']
        self.assertEqual((stop['operation'], stop['address']), ('read', 0x60000308))
        self.assertEqual(result['registers']['pc'], 0x21B0D0)  # flash_nand_ctlr_a_read_spare_bytes
        self.assertEqual(result['instructions'], 5188864)
        # Probe: 0, reset 7, 5, 6, then ID 0xADBC matches HYNIX_H8AES0UQ0MCP; first read command 2.
        self.assertEqual(result['nand_controller']['commands'], [0, 7, 5, 6, 2])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_nand_select_self_check_reaches_controller_registers(self):
        result = probe(self.firmware, 5300000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1, nand_controller=True, nand_select_word=2)
        self.assertEqual(result['stop'], 'unmapped_memory')
        self.assertEqual(result['unmapped']['address'], 0x60000328)  # NAND controller config word
        self.assertEqual(result['registers']['pc'], 0x21B77C)  # flash_nand_ctlr_a_set_cfg_registers
        self.assertEqual(result['instructions'], 5187689)
        self.assertEqual(result['interrupt_device']['nand_select']['test_pulses'], 1)
        self.assertEqual(result['interrupt_device']['nand_select']['value'], 2)
        self.assertTrue(result['payload_verified'])

    @slow
    def test_nand_flash_type_reaches_nand_controller(self):
        result = probe(self.firmware, 5300000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000}, flash_type_bit0=1)
        self.assertEqual(result['stop'], 'unsupported_register')
        stop = result['unsupported_register']
        self.assertEqual((stop['operation'], stop['address'], stop['size']), ('read', 0x80000488, 4))
        self.assertEqual(result['registers']['pc'], 0x21A3D8)  # flash_nand_ctlr_a_clear_op_status_bit
        self.assertEqual(result['instructions'], 5187594)
        self.assertEqual(result['interrupt_device']['flash_type']['reads'], 1)
        self.assertTrue(result['payload_verified'])

    @slow
    def test_idle_mdp_status_lets_ccs_script_start_and_reach_flash_probe(self):
        result = probe(self.firmware, 5300000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0},
                       mdp_registers={0x00: 0, 0x20: 0, 0x1C: 0}, mdp_debug_bus={0x2C0: 0x31000000})
        self.assertEqual(result['stop'], 'unsupported_register')
        stop = result['unsupported_register']
        self.assertEqual((stop['operation'], stop['address'], stop['size']), ('read', 0x80000274, 4))
        self.assertEqual(result['registers']['pc'], 0x219D78)  # flash_msm_get_device_type
        self.assertEqual(result['instructions'], 5187195)
        mdp = result['interrupt_device']['mdp']
        # mdp_set_ccs: script address in +0x08, start in +0x04, busy bit 0 of +0x1C read idle.
        self.assertEqual(mdp['first_writes'][-2:], [(0x08, 4, 0x03125D00), (0x04, 4, 1)])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_mdp_debug_bus_version_lets_mdp_init_reach_ccs_setup(self):
        result = probe(self.firmware, 5200000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0},
                       mdp_registers={0x00: 0, 0x20: 0}, mdp_debug_bus={0x2C0: 0x31000000})
        self.assertEqual(result['stop'], 'unsupported_register')
        stop = result['unsupported_register']
        self.assertEqual((stop['operation'], stop['address'], stop['size']), ('read', 0x80000E1C, 4))
        self.assertEqual(result['registers']['pc'], 0x27E707A)  # mdp_set_ccs
        self.assertEqual(result['instructions'], 5131723)
        self.assertEqual(result['interrupt_device']['mdp']['debug_bus_reads'], [0x2C0])
        self.assertIn('mdp_init', [e['name'] for e in result['display_trace']['events']])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_gpio_input_hypothesis_lets_led_matrix_i2c_reach_mdp_hw_init(self):
        # Bank 5 SDA (0x100) released and read low: every AN32054A byte is ACKed.
        result = probe(self.firmware, 4700000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0},
                       probe_idle_irq=True, probe_idle_irq_source=27, probe_idle_irq_count=32,
                       probe_idle_irq_spacing=32768, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0}, gpio_input_bits={5: 0})
        self.assertEqual(result['stop'], 'unsupported_register')
        stop = result['unsupported_register']
        self.assertEqual((stop['operation'], stop['address'], stop['size'], stop['value']), ('write', 0x80000E0C, 2, 0x1801))
        self.assertEqual(result['registers']['pc'], 0x27E711E)  # mdp_hw_init
        self.assertEqual(result['instructions'], 4610667)
        gpio = result['interrupt_device']['gpio_input']
        self.assertEqual(gpio['reads'], 162)
        acks = [r for r in gpio['first_reads'] if r['output_enable'] == 0xA7]
        self.assertEqual(len(acks), 18)
        self.assertTrue(all(r['value'] & 0x100 == 0 for r in acks))
        self.assertTrue(result['payload_verified'])

    @slow
    def test_mddi_client_register_response_wakes_hs_task(self):
        result = probe(self.firmware, 4400000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0}, probe_idle_irq=True, probe_idle_irq_source=27, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10, 0x30: 0, 0x58: 0},
                       mddi_client_registers={0xBB: 0})
        self.assertEqual(result['stop'], 'instruction_budget')
        host = result['interrupt_device']['mddi_host']
        self.assertEqual(host['client_reads'], [dict(client=0, register=0xBB, value=0)])
        self.assertEqual(host['pending_client_reads'], [])
        self.assertEqual(host['irqs_delivered'], 2)
        self.assertEqual([e['instruction_count'] for e in result['mddi_irq_events']], [4318330, 4320417])
        waits = [e['rex_wait'] for e in result['svc_tail'] if e.get('rex_wait')]
        hs = [w for w in waits if w['name'] == 'HS']
        self.assertEqual((hs[0]['wait_mask'], hs[0]['caller_return']), (0x1000000, 0x1B7FDFB))
        self.assertEqual((hs[-1]['wait_mask'], hs[-1]['caller_return']), (0x80000000, 0x8BE49D))  # rex_timed_wait
        self.assertTrue(any('Unverified MDDI client register values 0xbb=0x0' in a for a in result['assumptions']))
        self.assertTrue(result['payload_verified'])

    @slow
    def test_mddi_host_profile_takes_link_list_irq_and_requests_reverse_data(self):
        result = probe(self.firmware, 4400000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0}, probe_idle_irq=True, probe_idle_irq_source=27, co_registers={7: 0},
                       hw_revision_word=0x100C00E1, mddi_registers={0x68: 0, 0x8C: 0x10})
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x80000800)
        self.assertEqual(result['unsupported_register']['value'], 0x600)  # SEND_REV_ENCAP with no client value
        self.assertIn('Unknown MDDI client register 0xbb', result['unsupported_register']['error'])
        self.assertEqual(result['instructions'], 4319587)
        host = result['interrupt_device']['mddi_host']
        self.assertEqual(host['commands'], [0x400, 0xA00, 0x301, 0x501, 0x900, 0x700, 0x600])
        self.assertEqual([e['offset'] for e in host['read_log']], [0x68, 0x8C, 0x1C, 0x1C, 0x1C])
        self.assertEqual(host['registers'][0x68], 0xA810F)
        self.assertEqual(host['forward_lists'], [0x058DD280])
        self.assertEqual(host['registers'][0x20], 0x058DDA00)
        self.assertEqual(host['registers'][0x1C], 0x47EF4)
        self.assertEqual(host['irqs_delivered'], 1)
        self.assertEqual([e['instruction_count'] for e in result['mddi_irq_events']], [4318330])
        pic = result['interrupt_device']['single_pending_source']
        self.assertEqual(pic['acknowledgements'], [dict(source=27, bank=1, mask=4)])
        self.assertEqual(pic['active_source'], 40)  # stop is inside mddi_host_isr, which issues SEND_REV_ENCAP
        self.assertEqual(len(result['idle_irq_probe']['events']), 1)
        self.assertFalse(result['display_trace']['frame_captured'])
        self.assertTrue(any('MDDI host at physical 0x80000800' in a for a in result['assumptions']))
        self.assertTrue(result['payload_verified'])

    @slow
    def test_hw_revision_profile_reaches_first_mddi_host_register_write(self):
        result = probe(self.firmware, 6000000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0}, probe_idle_irq=True, probe_idle_irq_source=27, co_registers={7: 0},
                       hw_revision_word=0x100C00E1)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['operation'], 'write')
        self.assertEqual(result['unsupported_register']['address'], 0x80000800)
        self.assertEqual(result['unsupported_register']['value'], 0x400)
        self.assertEqual(result['registers']['pc'], 0xF3B602)
        self.assertEqual(result['instructions'], 4314803)
        revision = result['interrupt_device']['hw_revision']
        self.assertEqual((revision['reads'], revision['version'], revision['part_number']), (1, 1, 0xC0))
        self.assertTrue(any('chip revision word 0x80000A40=0x100c00e1' in a for a in result['assumptions']))
        self.assertTrue(result['payload_verified'])

    @slow
    def test_external_co_reg7_profile_reaches_first_mddi_initialization(self):
        result = probe(self.firmware, 6000000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0}, probe_idle_irq=True, probe_idle_irq_source=27, co_registers={7: 0})
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x80000A40)
        self.assertEqual(result['registers']['pc'], 0xF3B5F6)
        self.assertEqual(result['instructions'], 4314772)
        ports = result['external_co_ports']
        self.assertEqual(ports['initial_register_hypotheses'], {7: 0})
        self.assertEqual(ports['read_log'], [dict(address=7, value=0)])
        self.assertEqual(ports['writes'], 3)
        self.assertEqual(ports['port_write_counts'], {4: 1, 0: 2})
        self.assertFalse(ports['status_modeled'])
        self.assertFalse(ports['command_effects_modeled'])
        events = result['display_trace']['events']
        self.assertEqual([e['pc'] for e in events], [0xF3B6E0, 0xF3B5F2])
        self.assertTrue(all(e['name'] == 'mddi_host_init' for e in events))
        self.assertFalse(result['display_trace']['frame_captured'])
        self.assertTrue(any('Unverified initial external Co bytes 0x7=0x0' in a for a in result['assumptions']))
        self.assertTrue(result['payload_verified'])

    @slow
    def test_source27_reaches_amss_and_drains_single_timer_irq(self):
        result = probe(self.firmware, 6000000, 600, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0}, probe_idle_irq=True, probe_idle_irq_source=27)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x38000006)
        self.assertEqual(result['registers']['pc'], 0x27E05E2)
        self.assertEqual(result['instructions'], 4287081)
        self.assertEqual(result['external_co_ports']['selected_address'], 7)
        self.assertIsNone(result['external_co_ports']['initial_register_hypotheses'])
        self.assertEqual(result['external_co_ports']['reads'], 0)
        events = result['idle_irq_probe']['events']
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['pic_source_hypothesis'], 27)
        pending = result['interrupt_device']['single_pending_source']
        self.assertEqual((pending['requests'], pending['source_reads'], pending['next_pending_reads']), (1, 1, 1))
        self.assertIsNone(pending['pending_source'])
        self.assertIsNone(pending['active_source'])
        self.assertEqual(pending['acknowledgements'], [dict(source=27, bank=1, mask=4)])
        self.assertGreaterEqual(pending['diagnostic_reads'], 8)
        self.assertFalse(pending['diagnostic_values_known'])
        self.assertGreaterEqual(pending['empty_stack_reads'], 1)
        self.assertTrue(any(e['pc'] == 0xE82722 and e.get('value') == 0x3F
                            for e in result['pic_trace']['events']))
        self.assertGreater(result['exception_counts'][2], 1080)
        self.assertTrue(any('Zero representatives for unknown PIC' in a for a in result['assumptions']))
        self.assertTrue(result['payload_verified'])

    @slow
    def test_repeated_source28_uses_second_bank_and_completes_guest_irq_path(self):
        result = probe(self.firmware, 4300000, 240, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0}, probe_idle_irq=True, probe_idle_irq_source=28,
                       probe_idle_irq_count=2, probe_idle_irq_spacing=32768)
        self.assertEqual(result['stop'], 'instruction_budget')
        self.assertEqual(result['instructions'], 4300000)
        events = result['idle_irq_probe']['events']
        self.assertEqual(len(events), 2)
        self.assertGreaterEqual(events[1]['instruction_count'] - events[0]['instruction_count'], 32768)
        self.assertTrue(all(e['pic_source_hypothesis'] == 28 for e in events))
        pending = result['interrupt_device']['single_pending_source']
        self.assertEqual((pending['requests'], pending['source_reads'], pending['completion_reads']), (2, 2, 2))
        self.assertIsNone(pending['pending_source'])
        self.assertIsNone(pending['active_source'])
        self.assertEqual(pending['acknowledgements'], [dict(source=28, bank=1, mask=8)] * 2)
        self.assertEqual(result['interrupt_device']['enable'], [0x10000, 0x6104C])
        trace = result['pic_trace']['events']
        self.assertEqual(result['pic_trace']['dropped'], 0)
        for pc, value in ((0xF00131E8, 8), (0xE82F2E, 0), (0xE827DE, 8)):
            self.assertTrue(any(e['operation'] == 'write' and e['address'] == 0x80000434
                                and e['pc'] == pc and e['value'] == value for e in trace))
        samples = result['kernel_scheduler_trace']['samples']
        self.assertEqual(samples[0]['clock'], 0)
        self.assertEqual(samples[-1]['clock'], 10000)
        self.assertTrue(all(sample['tick_step'] == 5000 and not sample['errors'] for sample in samples))
        waits = [call['rex_wait'] for call in result['svc_tail'] if 'rex_wait' in call]
        self.assertEqual(len(waits), 5)
        self.assertTrue(all(wait['name'] and 'error' not in wait for wait in waits))
        self.assertTrue(all(wait['requested_mask'] == wait['wait_mask'] for wait in waits))
        self.assertTrue(all(not wait['signals'] & wait['wait_mask'] for wait in waits))
        self.assertTrue(result['payload_verified'])
        self.assertEqual(result['display_trace']['events'], [])

    @slow
    def test_idle_irq_probe_enters_guest_handler_and_stops_at_unknown_source(self):
        result = probe(self.firmware, 5000000, 240, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0}, probe_idle_irq=True)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x8000049C)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['registers']['pc'], 0xF00130D4)
        self.assertEqual(result['instructions'], 4192024)
        events = result['idle_irq_probe']['events']
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]['instruction_count'], 4191975)
        self.assertEqual(events[0]['pc'], 0xF000816C)
        self.assertEqual(events[0]['return_address'], 0xF0008170)
        self.assertEqual(events[0]['vector'], 0xFFFF0018)
        self.assertFalse(events[0]['controller_source_known'])
        self.assertTrue(any(i['pc'] == 0xFFFF0018 for i in result['trace_tail']))
        self.assertTrue(any('Experimental one-shot external IRQ request' in a for a in result['assumptions']))
        self.assertTrue(result['payload_verified'])
        self.assertEqual(result['display_trace']['events'], [])

    @slow
    def test_i2c_control_profile_records_uim_initialization_writes(self):
        result = probe(self.firmware, 4200000, 240, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0, i2c_control_words={8: 0, 0xA: 0})
        self.assertEqual(result['stop'], 'instruction_budget')
        self.assertEqual(result['instructions'], 4200000)
        uim = result['uim_initialization']
        self.assertEqual(uim['writes'], 26)
        self.assertEqual(uim['last_writes'][0x13C], 0x241)
        self.assertEqual([e['value'] for e in uim['write_history'] if e['offset'] == 0x110],
                         [2, 8, 0x30, 0x40, 0x80, 0x10, 0x10, 0x20, 0x20, 0x50, 4])
        self.assertFalse(uim['card_presence_known'])
        self.assertTrue(any('UIM initialization full writes recorded' in a for a in result['assumptions']))
        control = result['i2c_control']
        self.assertEqual(control['registers'], {8: 0x8000, 0xA: 0x8000})
        self.assertEqual((control['reads'], control['writes']), (4, 4))
        self.assertEqual(control['write_history'], [dict(offset=0xA, value=0x8000),
                                                    dict(offset=8, value=0x8000)] * 2)
        self.assertEqual(result['interrupt_device']['i2c_clock_control']['write_history'], [0x730, 0x730])
        self.assertTrue(any('Unverified initial 16-bit I2C control words' in a for a in result['assumptions']))
        self.assertTrue(result['payload_verified'])
        self.assertEqual(result['display_trace']['events'], [])

    @slow
    def test_clock_reset_profile_passes_i2c_clock_write(self):
        result = probe(self.firmware, 4200000, 240, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0}, clock_reset_word=0)
        self.assertEqual(result['stop'], 'unmapped_memory')
        self.assertEqual(result['unmapped']['address'], 0x3003000A)
        self.assertEqual(result['registers']['pc'], 0x1831BFC)
        self.assertEqual(result['instructions'], 4007855)
        self.assertEqual(result['interrupt_device']['i2c_clock_control']['write_history'], [0x730])
        reset = result['interrupt_device']['clock_reset_control']
        self.assertEqual(reset['write_history'], [0x8000, 0, 0x8000, 0])
        self.assertEqual((reset['reads'], reset['writes']), (4, 4))
        self.assertTrue(any('Unverified initial clock reset word' in a for a in result['assumptions']))
        self.assertTrue(result['payload_verified'])
        self.assertEqual(result['display_trace']['events'], [])

    @slow
    def test_bbrx_profile_reads_bbrx_register_and_reaches_irq_word_08(self):
        result = probe(self.firmware, 4200000, 240, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0,
                       bbrx_registers={0x01: 0})
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x80000008)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['registers']['pc'], 0x56D876)
        self.assertEqual(result['instructions'], 4006465)
        aux = result['auxiliary_clock_init']['ssbi_channels']
        self.assertEqual((aux['commands'], aux['status_reads'], aux['data_reads']), (1, 1, 1))
        self.assertEqual(aux['bbrx']['read_log'], [dict(slave=0, address=1, value=0)])
        self.assertTrue(any('BBRX register hypotheses 0x01=0x00' in a for a in result['assumptions']))
        self.assertTrue(result['payload_verified'])

    @slow
    def test_adie_profile_passes_adie_init_and_reaches_aux_ssbi_write(self):
        result = probe(self.firmware, 4200000, 240, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0, adie_a04_bits=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x90005610)
        self.assertEqual(result['unsupported_register']['operation'], 'write')
        self.assertEqual(result['unsupported_register']['value'], 0x10)
        self.assertEqual(result['registers']['pc'], 0xFC2388)
        self.assertEqual(result['instructions'], 4004435)
        adie = result['interrupt_device']['adie_control']
        self.assertEqual((adie['reads'], adie['writes'], adie['discarded_reads']), (2, 4, 2))
        sbi = result['slow_counter']['ssbi_channels']
        self.assertEqual((sbi['pmic']['reads'], sbi['pmic']['writes']), (538, 71))
        self.assertEqual((sbi['adie']['reads'], sbi['adie']['writes']), (0, 32))
        self.assertTrue(any('ADIE control 0x80000A04' in a for a in result['assumptions']))
        self.assertTrue(result['payload_verified'])

    @slow
    def test_pmic_fill_profile_finishes_pmic_init_and_reaches_a04_control(self):
        result = probe(self.firmware, 4200000, 240, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0}, pmic_fill=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x80000A04)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['registers']['pc'], 0x245F264)
        self.assertEqual(result['instructions'], 3994632)
        pmic = result['slow_counter']['ssbi_channels']['pmic']
        self.assertEqual((pmic['reads'], pmic['writes']), (538, 71))
        self.assertTrue(any('all other registers 0x00' in a for a in result['assumptions']))
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_pmic_rev_id_profile_reads_rev_id_and_reaches_vreg_status(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0, pmic_registers={0x02: 0xB0})
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x80005008)
        self.assertEqual(result['unsupported_register']['value'], 0x01180000)
        self.assertIn('Unknown PMIC register 0x18', result['unsupported_register']['error'])
        self.assertEqual(result['instructions'], 3771375)
        pmic = result['slow_counter']['ssbi_channels']['pmic']
        self.assertEqual([e['address'] for e in pmic['read_log']], [0x02, 0x02])
        self.assertTrue(any('PMIC register hypotheses 0x02=0xb0' in a for a in result['assumptions']))
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_ssbi_ready_profile_reaches_first_read_command(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0,
                       ssbi_busy_bit0=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['operation'], 'write')
        self.assertEqual(result['unsupported_register']['address'], 0x80005008)
        self.assertEqual(result['unsupported_register']['value'], 0x01020000)
        self.assertEqual(result['registers']['pc'], 0xFC23E0)
        self.assertEqual(result['instructions'], 3770214)
        self.assertEqual(result['slow_counter']['ssbi_channels']['busy_reads'], 2)
        self.assertTrue(any('SSBI-like channel busy bit 0=0' in a for a in result['assumptions']))
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_hw_misc_profile_passes_init_and_reaches_ssbi_busy_poll(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1, hw_misc_word=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x80005014)
        self.assertEqual(result['registers']['pc'], 0xFC2124)
        self.assertEqual(result['instructions'], 3770147)
        aux = result['auxiliary_clock_init']
        self.assertEqual(aux['hw_misc']['registers'], {0x808: 0x0F002248, 0x80C: 0x0448107F, 0x830: 0x1A0})
        self.assertEqual(aux['hw_misc']['discarded_reads'], 1)
        self.assertEqual(aux['write_only_constants'], {0x81C: 1, 0x504: 1})
        self.assertEqual(result['slow_counter']['ssbi_channels']['control'], {0: 0x8015, 0x100: 0x8015})
        aux_ssbi = aux['ssbi_channels']['registers']
        self.assertEqual({aux_ssbi[0x580 + n * 0x28 + 8] for n in range(3)}, {0x8015})
        self.assertEqual((aux_ssbi[0x600], aux_ssbi[0x604]), (0, 7))
        self.assertEqual(result['slow_counter']['mao_initialization']['registers'][0x33C], 4)
        self.assertTrue(any('hw_misc' in a for a in result['assumptions']))
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_timer_status_profile_returns_and_reaches_hw_misc_control(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0, timer_write_status_bit0=1)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x90005808)
        self.assertEqual(result['registers']['pc'], 0x2DE7544)
        self.assertEqual(result['instructions'], 3767807)
        timer = result['slow_counter']['timer_compare']
        self.assertEqual((timer['writes'],timer['status_reads']), (1,1))
        self.assertEqual(timer['compare_value'], 0xFFF0724D)
        self.assertEqual(timer['status_bit0_hypothesis'], 1)
        self.assertFalse(timer['irq_delivery_modeled'])
        self.assertFalse(timer['synchronization_modeled'])
        self.assertTrue(any('Unverified timer write status' in a for a in result['assumptions']))
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_dmov_start_status_profile_reaches_unknown_timer_postwrite_status(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0,
                       dmov_start_status_bits=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x800054C0)
        self.assertEqual(result['registers']['pc'], 0x2EE94D8)
        self.assertEqual(result['instructions'], 3745638)
        bus = result['dmov_bus_control']
        self.assertEqual(bus['channel_start_status']['status_reads'], 8)
        self.assertEqual(bus['channel_start_status']['fifo_reads'], 0)
        self.assertEqual(bus['channel_probe']['result_reads'], 64)
        self.assertEqual(bus['debug_bit0']['reads'], 16)
        self.assertEqual(bus['debug_bit0']['command_writes'], 8)
        self.assertEqual(bus['debug_bit0']['commands'], [dict(offset=0x280+4*n,value=0) for n in range(8)])
        self.assertEqual(bus['channel_configuration']['writes'], 8)
        self.assertFalse(bus['channel_start_status']['hardware_status_generated'])
        self.assertEqual(result['slow_counter']['timer_compare']['writes'], 1)
        self.assertIsNone(result['slow_counter']['timer_compare']['status_bit0_hypothesis'])
        self.assertTrue(any('Unverified DMOV channel-start STATUS bits' in a for a in result['assumptions']))
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_dmov_debug_profile_programs_conf_and_reaches_used_status_read(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0, dmov_debug_bit0=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x90400200)
        self.assertEqual(result['registers']['pc'], 0x14EAE32)
        self.assertEqual(result['instructions'], 3734492)
        bus = result['dmov_bus_control']
        self.assertEqual(bus['debug_bit0']['reads'], 1)
        self.assertEqual(bus['debug_bit0']['hypothesis'], 0)
        self.assertFalse(bus['debug_bit0']['upper_bits_known'])
        self.assertEqual(bus['channel_configuration']['registers'][0x240], 0x8C7)
        self.assertEqual(bus['channel_configuration']['writes'], 1)
        self.assertEqual(bus['channel_probe']['result_reads'], 8)
        self.assertTrue(any('Unverified DMOV DBG_0 bit 0=0' in a for a in result['assumptions']))
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_dmov_fixed_reads_reach_actual_debug_bit_branch(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0,
                       dmov_clock_bits=0, dmov_bus_bits=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x90400280)
        self.assertEqual(result['registers']['pc'], 0x1E4182A)
        self.assertEqual(result['instructions'], 3734339)
        self.assertEqual(result['auxiliary_clock_init']['programmed_registers'][0x838], 3)
        bus = result['dmov_bus_control']
        self.assertEqual(bus['value'], 0xC0)
        self.assertEqual((bus['reads'], bus['writes'], bus['channel_initialization_writes']), (15,24,16))
        expected = {**{0x280+4*n:2 for n in range(8)}, **{0x240+4*n:0x8F for n in range(8)}}
        self.assertEqual(bus['channel_initialization'], expected)
        self.assertFalse(bus['transfers_modeled'])
        self.assertEqual(bus['ci_programming']['configuration'],
                         {0x390:0xCF000008, 0x394:0xD3D00008, 0x398:0x91910001,
                          0x39C:0x92920008, 0x3A0:0x93930008})
        self.assertEqual((bus['ci_programming']['writes'], bus['ci_programming']['discarded_reads']), (5,5))
        self.assertEqual(bus['device_initialization']['commands'], [0xFFFFFFFF,0])
        self.assertEqual(bus['device_initialization']['phase'], 0)
        probe_reads = bus['channel_probe']
        self.assertEqual((probe_reads['status_reads'],probe_reads['result_reads'],probe_reads['remaining']), (1,8,0))
        self.assertIsNone(probe_reads['active_channel'])
        self.assertFalse(probe_reads['status_value_known'])
        self.assertFalse(probe_reads['fifo_contents_known'])
        self.assertTrue(any('discarded RSLT FIFO reads' in a for a in result['assumptions']))
        self.assertTrue(any('discarded DMOV CI read' in a for a in result['assumptions']))
        self.assertTrue(any('Unverified initial DMOV bus bits' in a for a in result['assumptions']))
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_clock_pulse_passes_and_reaches_dmov_initialization(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0, mao_irq_word=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x90005838)
        self.assertEqual(result['registers']['pc'], 0xED9D20)
        self.assertEqual(result['instructions'], 3733177)
        mao = result['slow_counter']['mao_interrupt']
        self.assertEqual(mao['registers'], {0x328:0xFFFFFE07, 0x32C:0xFFDFF6FF, 0x324:0})
        self.assertEqual((mao['reads'], mao['writes'], mao['clear_requests']), (128, 132, 2))
        self.assertEqual(result['interrupt_device']['pic_groups']['ack_requests'][0x40C],
                         dict(last_value=0x80000, writes=1))
        self.assertTrue(any('Unverified initial MAO interrupt' in a for a in result['assumptions']))
        pulse = result['auxiliary_clock_init']['reset_pulse']
        self.assertEqual(pulse['commands'], [1,0])
        self.assertEqual((pulse['reads'], pulse['writes'], pulse['phase']), (2,2,0))
        self.assertFalse(pulse['hardware_effects_modeled'])
        self.assertTrue(any('discarded clock pulse reads' in a for a in result['assumptions']))
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_gpio_interrupt_init_and_mao_constants_reach_unknown_mao_irq_mask(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x8000532C)
        self.assertEqual(result['registers']['pc'], 0xBE4D74)
        self.assertEqual(result['instructions'], 3720612)
        primary = result['interrupt_device']
        secondary = result['secondary_pic']['groups']
        self.assertEqual(len(primary['config']), 51)
        self.assertEqual(len(primary['pic_groups']['ack_requests']), 6)
        self.assertEqual(len(secondary['ack_requests']), 2)
        self.assertTrue(all(v['last_value'] == 0xFFFFFFFF for v in secondary['ack_requests'].values()))
        self.assertFalse(primary['pic_groups']['pending_state_modeled'])
        gpio = primary['gpio_interrupt']
        other_gpio = result['secondary_pic']['gpio_interrupt']
        self.assertEqual((gpio['writes'], other_gpio['writes']), (16, 8))
        self.assertEqual(gpio['commands'][0x590]['writes'], 2)
        self.assertEqual(gpio['configuration'][0x5B8], 0xFFFFFFFF)
        mao = result['slow_counter']['mao_initialization']
        self.assertEqual(mao['writes'], 6)
        self.assertEqual(mao['registers'], {0x310:0x80, 0x338:0x38185F7F, 0x33C:0,
                                          0x36C:0, 0x344:1, 0x318:0x630008})
        self.assertFalse(mao['hardware_effects_modeled'])
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_pic_trigger_profile_finishes_source_table_and_reaches_group_mask_clear(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0, pic_trigger_word=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['operation'], 'write')
        self.assertEqual(result['unsupported_register']['address'], 0x80000454)
        self.assertEqual(result['unsupported_register']['value'], 0)
        self.assertEqual(result['registers']['pc'], 0xE82F08)
        self.assertEqual(result['instructions'], 3546560)
        first = result['interrupt_device']['pic_trigger']
        second = result['secondary_pic']
        self.assertEqual(first['registers'], {0x460: 0, 0x464: 15, 0x468: 7, 0x470: 7})
        self.assertEqual(second['registers'], {0x5F4: 15, 0x580: 2, 0x57C: 2})
        self.assertEqual((first['reads'], first['writes']), (16, 16))
        self.assertEqual((second['reads'], second['writes']), (6, 6))
        self.assertTrue(any('Unverified initial PIC trigger' in a for a in result['assumptions']))
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_pic_control_profile_passes_platform_init_and_reaches_trigger_word(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0, pic_control_bits=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x80000468)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['registers']['pc'], 0xE82B18)
        self.assertEqual(result['instructions'], 3545498)
        pic = result['interrupt_device']['pic_control']
        self.assertEqual(pic['value'], 7)
        self.assertEqual(pic['write_history'], [1, 3, 7])
        self.assertEqual((pic['reads'], pic['writes']), (3, 3))
        self.assertTrue(any('Unverified initial PIC' in a for a in result['assumptions']))
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_clock_a00_profile_finishes_clk_regime_init_and_reaches_next_control(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0,
                       clock_a00_bit0=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x8000046C)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['registers']['pc'], 0x1B08AFA)
        self.assertEqual(result['instructions'], 3543216)
        device = result['interrupt_device']
        self.assertEqual(device['clock_status_a00']['reads'], 1)
        self.assertEqual(device['clock_boot']['registers'][0] & 0x20000, 0x20000)
        self.assertEqual(result['auxiliary_clock_init']['write_only_constants'], {0x81C: 1})
        self.assertTrue(any('0x80000A00 bit 0=0' in a for a in result['assumptions']))
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_aux_clock04_profile_sets_bit_one_and_reaches_clock_status_read(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0, aux_clock04_bits=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x80000A00)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['registers']['pc'], 0x18105CC)
        self.assertEqual(result['instructions'], 3542092)
        aux = result['auxiliary_clock_init']
        self.assertEqual((aux['control04_value'], aux['control04_writes']), (2, [2]))
        self.assertTrue(any('0x90005004=0x0' in a for a in result['assumptions']))
        shadow = result['interrupt_device']['shadow_writes']
        self.assertEqual((shadow['registers'], shadow['counts']), ({0x260: 0}, {0x260: 1}))
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_cgc_profile_passes_all_banks_and_reaches_next_unknown_control(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0, cgc_initial_word=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['unsupported_register']['address'], 0x90005004)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['registers']['pc'], 0x56CE04)
        self.assertEqual(result['instructions'], 3538594)
        banks = result['cgc_banks']
        self.assertEqual(banks['0x90000000']['registers'], {0x494: 0, 0x4A4: 0, 0x694: 0, 0x6A4: 0})
        self.assertEqual(banks['0x90001000']['registers'], {0x3C: 0, 0x40: 2, 0x910: 0, 0x918: 0})
        self.assertEqual(sum(b['reads'] for b in banks.values()), 12)
        self.assertEqual(sum(b['writes'] for b in banks.values()), 21)
        self.assertEqual(result['clock_gate_init']['clear_writes'], 1)
        self.assertEqual(result['auxiliary_clock_init']['written_value'], 0x4F0)
        self.assertTrue(any('Unverified initial CGC' in a for a in result['assumptions']))
        self.assertTrue(any('retains guest writes' in a for a in result['assumptions']))
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_clock_inversion_profile_passes_clear_and_reaches_cgc_preserved_word(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0,
                       clock_inversion_word=0)
        self.assertEqual(result['stop'], 'unmapped_memory')
        self.assertEqual(result['unmapped']['address'], 0x90000494)
        self.assertEqual(result['unmapped']['instruction']['instruction'], 'ldr r1, [r5, #0x14]')
        self.assertEqual(result['registers']['pc'], 0x180F2B0)
        self.assertEqual(result['instructions'], 3532479)
        self.assertTrue(result['auxiliary_clock_init']['clear_written'])
        self.assertEqual(result['auxiliary_clock_init']['written_value'], 0)
        self.assertEqual(result['clock_gate_init']['written_value'], 1)
        self.assertEqual((result['clock_gate_init']['reads'], result['clock_gate_init']['writes']), (1, 1))
        self.assertTrue(any('0x56C72A' in item for item in result['assumptions']))
        self.assertTrue(any('0x90004D08' in item for item in result['assumptions']))
        device = result['interrupt_device']['clock_inversion']
        self.assertEqual(device['registers'], {0x124: 0x400000, 0x128: 0x40})
        self.assertEqual((device['reads'], device['writes']), (2, 2))
        self.assertFalse(device['physical_inversion_modeled'])
        self.assertFalse(result['display_trace']['events'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_aux_clock_zero_profiles_program_both_banks_before_next_unknown_source(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0, aux_clock94_bits=0, aux_clock90_bits=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['instructions'], 3530824)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x80000124)
        self.assertEqual(result['registers']['pc'], 0x180F838)
        aux = result['auxiliary_clock_init']
        self.assertEqual((aux['reads'], aux['writes']), (14, 48))
        self.assertEqual(aux['control94_bits_hypothesis'], 0)
        self.assertEqual(aux['control90_bits_hypothesis'], 0)
        self.assertEqual(aux['programmed_registers'][0x94], 0x140000)
        self.assertEqual(aux['programmed_registers'][0x90], 0)
        self.assertEqual(aux['switch_commands'], [1, 0])
        self.assertEqual(len(aux['programmed_registers']), 29)
        self.assertFalse(aux['hardware_effects_modeled'])
        main = result['interrupt_device']['misc_clock']['register_latches']
        for offset, value in ((0xA4, 492306432), (0xA8, 357171476), (0xB4, 14810111),
                               (0xB8, 4242538772), (0xC0, 180), (0x100, 20)):
            self.assertEqual(main[offset], value)
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_mclk_divider_zero_profile_returns_and_programs_aux_params(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0,
                       mclk_divider_bits=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['instructions'], 3530185)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x90005094)
        self.assertEqual(result['registers']['pc'], 0x1810110)
        mclk = result['interrupt_device']['mclk']
        self.assertEqual(mclk['divider_bits_hypothesis'], 0)
        self.assertEqual(mclk['registers'][0x118], 11)
        self.assertEqual((mclk['reads'], mclk['writes']), (4, 7))
        aux = result['auxiliary_clock_init']
        self.assertEqual(aux['programmed_registers'], {0x48: 982, 0x4C: 341, 0x50: 64255, 0x54: 64596})
        self.assertEqual((aux['reads'], aux['writes']), (2, 6))
        self.assertFalse(aux['hardware_effects_modeled'])
        self.assertEqual(result['interrupt_device']['clock_boot']['registers'][0x158], 1)
        self.assertFalse(result['display_trace']['events'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    def test_original_mpmc_setter_fragment_records_refresh_word(self):
        page = 0x1FB1000
        segment = next(s for s in self.firmware.segments if s.virtual <= page < s.virtual+s.file_size)
        source = self.firmware.data[segment.offset+page-segment.virtual:
                                    segment.offset+page-segment.virtual+0x1000]
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        uc.mem_map(page, 0x1000)
        uc.mem_write(page, source)
        device = MemoryRefreshRegisters()
        def write(engine, offset, size, value, user):
            device.write(offset, size, value)
        def reject_read(*_):
            raise AssertionError('MPMC setter unexpectedly reads hardware')
        virtual = struct.unpack('<I', uc.mem_read(0x1FB1BB0, 4))[0]
        uc.mmio_map(virtual, 0x1000, reject_read, None, write, None)
        uc.reg_write(UC_ARM_REG_R0, 29)
        uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
        uc.emu_start(0x1FB1BAB, 0x1FB1BAE, count=2)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x1FB1BAE)
        self.assertEqual(device.state()['programmed_value'], 29)

    @slow
    def test_mclk_zero_profile_programs_switch_and_reports_display_progress(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0, mclk_initial_word=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['instructions'], 3526938)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x80000118)
        self.assertEqual(result['registers']['pc'], 0x180FAFA)
        mclk = result['interrupt_device']['mclk']
        self.assertEqual(mclk['registers'], {0x104: 0, 0x108: 20, 0x21C: 1, 0x13C: 36, 0x200: 0})
        self.assertEqual((mclk['reads'], mclk['writes']), (3, 6))
        self.assertEqual(mclk['switch_commands'], [1, 0])
        self.assertFalse(mclk['switch_status_modeled'])
        self.assertEqual(result['memory_refresh']['programmed_value'], 29)
        self.assertEqual(result['memory_refresh']['writes'], 1)
        self.assertFalse(result['memory_refresh']['dram_retention_modeled'])
        display = result['display_trace']
        self.assertEqual(len(display['watched_sites']), 6)
        self.assertFalse(display['events'])
        self.assertTrue(display['observation_only'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_pll_off_profile_programs_three_banks_before_unmodeled_clock_word(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0, pll_initial_mode=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['instructions'], 3526628)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x80000104)
        self.assertEqual(result['registers']['pc'], 0x180F920)
        pll = result['interrupt_device']['pll']
        self.assertEqual((pll['reads'], pll['writes']), (12, 24))
        self.assertEqual(pll['mode_history'],
                         [dict(offset=offset, value=value) for offset in (0x30, 0x4C, 0x84)
                          for value in (2, 6, 7)])
        self.assertEqual(pll['registers'][0x68], 0)
        for offset, params in ((0x30, (12, 4, 5, 0, 0x10480)),
                               (0x4C, (31, 0, 1, 0, 0x18481)),
                               (0x84, (9, 3, 5, 0, 0x10480))):
            self.assertEqual(pll['registers'][offset], 7)
            self.assertEqual(tuple(pll['registers'][offset+4*i] for i in range(1, 6)), params)
        self.assertFalse(pll['lock_status_modeled'])
        pause = result['interrupt_device']['clock_pause']
        self.assertEqual((pause['writes'], pause['total_requested_units']), (6, 5832))
        self.assertFalse(pause['stall_modeled'])
        self.assertTrue(any('CPU stall and elapsed hardware time not modeled' in item
                            for item in result['assumptions']))
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_clock_boot_profile_max_reaches_unmodeled_pll_word(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0x1FF,
                       clock_boot_bits=0x160000)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['instructions'], 3525857)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x80000030)
        self.assertEqual(result['registers']['pc'], 0x56B98E)
        boot = result['interrupt_device']['clock_boot']
        self.assertEqual(boot['retained_bits_hypothesis'], 0x160000)
        self.assertEqual(boot['registers'][0], 0x7FFFFFFF)
        self.assertEqual(boot['registers'][4], 0x3FFFF)
        self.assertEqual((boot['reads'], boot['writes']), (2, 2))
        aux = result['auxiliary_clock_init']
        self.assertEqual((aux['reads'], aux['writes'], aux['written_value']), (1, 1, 0xFFFFFFFF))
        self.assertFalse(aux['hardware_effects_modeled'])
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_clock_profile_zero_passes_to_next_unmodeled_register(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=0, clock_misc_reset=0)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['instructions'], 3525812)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x80000000)
        self.assertEqual(result['registers']['pc'], 0x180FFD6)
        clock = result['interrupt_device']['misc_clock']
        self.assertEqual(clock['initial_value_hypothesis'], 0)
        self.assertEqual(clock['value'], 0)
        self.assertEqual((clock['reads'], clock['writes']), (1, 1))
        self.assertEqual(clock['register_latches'], {0x228: 1})
        self.assertFalse(clock['frequencies_modeled'])
        self.assertFalse(clock['pll_lock_modeled'])
        self.assertTrue(any('0x80000014=0x0' in item for item in result['assumptions']))
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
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

    @slow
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

    @slow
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

    @slow
    def test_gpio_setup_configures_board_pins_and_preserves_group_masks(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['instructions'], 3522651)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x80000AAC)
        self.assertEqual(result['registers']['pc'], 0x17E7CB0)
        first = result['interrupt_device']['gpio_config']
        second = result['secondary_gpio']
        self.assertEqual(first['writes'], 164)
        self.assertEqual(second['writes'], 52)
        self.assertEqual(set(first['config']) | set(second['config']), set(range(108)) - {60, 61})
        self.assertEqual(len(first['config']), 80)
        self.assertEqual(len(second['config']), 26)
        self.assertFalse(set(first['config']) & set(second['config']))
        self.assertEqual(first['register_latches'],
                         {0x910: 0xE23A3FFB, 0x914: 53, 0x918: 2294874624, 0x91C: 423})
        self.assertEqual(second['register_latches'], {0x400: 32585, 0x404: 512})
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])

    @slow
    def test_gpio_drive_seed_seven_passes_setup_and_preserves_skipped_pins(self):
        result = probe(self.firmware, 4000000, 180, [(0x100000, 0x100000)],
                       early_irq=True, timer_setup=True, exceptions=True,
                       slow_counter=True, bootinfo_ram=True, watchdog=True,
                       diagnostics=True, boot_config=True, boot_pboot=True, boot_reset=True,
                       gpio_setup=True, gpio_drive_reset=7)
        self.assertEqual(result['stop'], 'unsupported_register')
        self.assertEqual(result['instructions'], 3525015)
        self.assertEqual(result['unsupported_register']['operation'], 'read')
        self.assertEqual(result['unsupported_register']['address'], 0x80000014)
        self.assertEqual(result['registers']['pc'], 0x180FF06)
        drive = result['interrupt_device']['gpio_drive']
        self.assertEqual(drive['reset_code_hypothesis'], 7)
        self.assertEqual((drive['reads'], drive['writes']), (15, 15))
        # Golden final registers from the separate seed-zero research run.
        zero = [65536, 286261248, 286331153, 286331153, 572662305, 286331153,
                286331153, 285217041, 1145323793, 1145324612, 286326784,
                268439825, 1118481, 17]
        for i, value in enumerate(zero):
            expected = value | (0x00770000 if i == 7 else 0)
            self.assertEqual(drive['registers'][0xAAC+4*i], expected)
        self.assertTrue(any('Unverified initial GPIO drive-strength code 7' in item
                            for item in result['assumptions']))
        self.assertFalse(result['guest_diagnostics'])
        self.assertTrue(result['payload_verified'])


if __name__ == '__main__':
    unittest.main()
