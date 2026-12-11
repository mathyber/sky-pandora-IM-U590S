"""Architectural exception banking and real guest return, without phone firmware."""
import struct
import unittest
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_INTR
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_CPSR, UC_ARM_REG_PC,
                               UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_SPSR,
                               UC_ARM_REG_R0)
from emulator.armv5 import enter_exception, enter_irq, cp_read, cp_write, classify_fault, effective_address, is_permanently_undefined
from emulator.diagnostics import memory_fill_snapshot
from emulator.devices import (EarlyInterruptRegisters, SlowCounter, UnsupportedRegister, SecondaryPICRegisters,
                              GPIOConfigPort, SecondaryGPIORegisters, GPIODriveStrength, MiscClockControl,
                              ClockBootControl, AuxiliaryClockInit, PLLRegisters, MCLKRegisters,
                              MemoryRefreshRegisters, ClockInversionRegisters, ClockGateInit, ClockCGCRegisters, DMOVBusControl,
                              HwMiscControl, SSBIChannels, AuxSSBIChannels,
                              PMICRegisters, AdieControl, AdieRegisters, BbrxRegisters, I2CControllerRegisters, UIMInitializationRegisters, pic_source_location, ExternalCoPorts)


class ExceptionTests(unittest.TestCase):
    def setUp(self):
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        self.uc.mem_map(0, 0x10000)
        cp_write(self.uc, 1, cp_read(self.uc, 1) & ~((1 << 13) | 1))

    def test_permission_matrix_for_sections_and_small_page_subpages(self):
        uc = self.uc
        cp_write(uc, 2, 0x4000)
        cp_write(uc, 3, 1 << 24)
        cp_write(uc, 1, cp_read(uc, 1) | 1)
        for section in (False, True):
            for ap in (1, 2, 3):
                for user in (False, True):
                    for access in ('read', 'write'):
                        uc.reg_write(UC_ARM_REG_CPSR, 0x10 if user else 0x13)
                        address = 0xE0000184
                        if section:
                            uc.mem_write(0x7800, struct.pack('<I', 2 | (12 << 5) | (ap << 10)))
                        else:
                            uc.mem_write(0x7800, struct.pack('<I', 0x8001 | (12 << 5)))
                            # Only first 1-KiB subpage uses AP under test; others use AP=3.
                            uc.mem_write(0x8000, struct.pack('<I', 0xAFC2 | (ap << 4)))
                        denied = user and (ap == 1 or ap == 2 and access == 'write')
                        with self.subTest(section=section, ap=ap, user=user, access=access):
                            if denied:
                                event = classify_fault(uc, address, access)
                                self.assertEqual(event['status'], 0xCD if section else 0xCF)
                                self.assertEqual(event['ap'], ap)
                            else:
                                with self.assertRaises(ValueError):
                                    classify_fault(uc, address, access)
                        if not section:
                            with self.assertRaises(ValueError):
                                classify_fault(uc, address+0x400, access)

    def test_permission_rejects_manager_ap_zero_and_honors_user_override(self):
        uc = self.uc
        cp_write(uc, 2, 0x4000)
        cp_write(uc, 1, cp_read(uc, 1) | 1)
        uc.mem_write(0x7800, struct.pack('<I', 2 | (12 << 5) | (2 << 10)))
        uc.reg_write(UC_ARM_REG_CPSR, 0x13)
        cp_write(uc, 3, 1 << 24)
        self.assertEqual(classify_fault(uc, 0xE0000184, 'write', force_user=True)['status'], 0xCD)
        cp_write(uc, 3, 3 << 24)
        with self.assertRaises(ValueError):
            classify_fault(uc, 0xE0000184, 'write', force_user=True)
        cp_write(uc, 3, 1 << 24)
        uc.mem_write(0x7800, struct.pack('<I', 2 | (12 << 5)))
        with self.assertRaises(ValueError):
            classify_fault(uc, 0xE0000184, 'write', force_user=True)

    def test_real_thumb_permission_abort_preserves_store_until_guest_changes_rights(self):
        uc = self.uc
        uc.mem_write(0x4000, struct.pack('<I', 0xC02))
        uc.mem_write(0x7800, struct.pack('<I', 0x8001 | (12 << 5)))
        uc.mem_write(0x8000, struct.pack('<I', 0xAAAA))  # physical A000, all AP=2
        cp_write(uc, 2, 0x4000)
        cp_write(uc, 3, 1 | (1 << 24))
        cp_write(uc, 1, cp_read(uc, 1) | 1)
        uc.reg_write(UC_ARM_REG_R0, 0xE0000000)
        uc.reg_write(UC_ARM_REG_R0+1, 0x184)
        uc.reg_write(UC_ARM_REG_R0+2, 0x12345678)
        uc.reg_write(UC_ARM_REG_CPSR, 0x30)
        uc.mem_write(0x1000, bytes.fromhex('4250'))
        faults = []
        def capture(engine, number, data):
            faults.append(number)
            engine.emu_stop()
        hook = uc.hook_add(UC_HOOK_INTR, capture)
        uc.emu_start(0x1001, 0x1002)
        uc.hook_del(hook)
        self.assertEqual(faults, [4])
        decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        decoder.detail = True
        instruction = next(decoder.disasm(bytes.fromhex('4250'), 0x1000))
        event = enter_exception(uc, 4, instruction)
        self.assertEqual((event['status'], cp_read(uc, 5), cp_read(uc, 6)),
                         (0xCF, 0xCF, 0xE0000184))
        self.assertEqual(bytes(uc.mem_read(0xA184, 4)), b'\0'*4)
        self.assertEqual(cp_read(uc, 3), 1 | (1 << 24))
        # Simulated guest handler explicitly changes domain rights, then returns.
        cp_write(uc, 3, 1 | (3 << 24))
        uc.mem_write(0x10, struct.pack('<I', 0xE25EF008))
        uc.emu_start(0x10, 0xFFFF, count=1)
        self.assertEqual(uc.reg_read(UC_ARM_REG_CPSR), 0x30)
        uc.emu_start(0x1001, 0x1002)
        self.assertEqual(bytes(uc.mem_read(0xA184, 4)), struct.pack('<I', 0x12345678))

    def test_memory_clear_call_snapshot_preserves_guest_and_records_bad_stack(self):
        uc = self.uc
        uc.reg_write(UC_ARM_REG_SP, 0x3000)
        uc.reg_write(UC_ARM_REG_LR, 0x12345679)
        uc.reg_write(UC_ARM_REG_R0, 0x4000)
        uc.reg_write(UC_ARM_REG_R0+1, 0xFFFFFFFC)
        uc.mem_write(0x3000, bytes(range(64)))
        context = uc.context_save()
        snapshot = memory_fill_snapshot(uc, 100, lambda address, size: bytes(uc.mem_read(address, size)))
        self.assertEqual((snapshot['destination'], snapshot['length'], snapshot['caller_lr']),
                         (0x4000, 0xFFFFFFFC, 0x12345679))
        self.assertEqual(snapshot['stack_bytes'], bytes(range(64)).hex())
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), context.reg_read(UC_ARM_REG_R0))
        self.assertEqual(uc.reg_read(UC_ARM_REG_SP), context.reg_read(UC_ARM_REG_SP))
        self.assertEqual(bytes(uc.mem_read(0x3000, 64)), bytes(range(64)))
        uc.reg_write(UC_ARM_REG_SP, 0x10000)
        snapshot = memory_fill_snapshot(uc, 101, lambda address, size: bytes(uc.mem_read(address, size)))
        self.assertIn('stack_error', snapshot)

    def test_external_irq_masks_banks_and_returns_to_arm_or_thumb_boundary(self):
        for thumb in (False, True):
            for high in (False, True):
                uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                uc.ctl_set_cpu_model(UC_CPU_ARM_926)
                uc.mem_map(0, 0x10000)
                uc.mem_map(0xFFFF0000, 0x1000)
                cp_write(uc, 1, (cp_read(uc, 1) & ~((1 << 13) | 1)) | (int(high) << 13))
                uc.reg_write(UC_ARM_REG_CPSR, 0xD2)  # IRQ bank
                uc.reg_write(UC_ARM_REG_SP, 0x3000)
                uc.reg_write(UC_ARM_REG_CPSR, 0xD3)  # interrupted SVC bank
                uc.reg_write(UC_ARM_REG_SP, 0x2000)
                uc.reg_write(UC_ARM_REG_LR, 0x5678)
                old = 0xA0000053 | (0x20 if thumb else 0)  # IRQ allowed, FIQ masked
                uc.reg_write(UC_ARM_REG_CPSR, old)
                uc.reg_write(UC_ARM_REG_PC, 0x1003 if thumb else 0x1004)
                pc = uc.reg_read(UC_ARM_REG_PC)
                uc.reg_write(UC_ARM_REG_R0, 0x12345678)
                event = enter_irq(uc)
                vector = 0xFFFF0018 if high else 0x18
                self.assertEqual(event['vector'], vector)
                self.assertEqual(uc.reg_read(UC_ARM_REG_LR), pc + 4)
                self.assertEqual(uc.reg_read(UC_ARM_REG_SPSR), old)
                self.assertEqual(uc.reg_read(UC_ARM_REG_SP), 0x3000)
                self.assertEqual(uc.reg_read(UC_ARM_REG_CPSR), (old & ~0x3F) | 0x92)
                # A nested masked IRQ must have no architectural side effects.
                self.assertIsNone(enter_irq(uc))
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), vector)
                self.assertEqual(uc.reg_read(UC_ARM_REG_SPSR), old)
                uc.mem_write(vector, struct.pack('<I', 0xE25EF004))  # subs pc,lr,#4
                uc.emu_start(vector, 0xFFFF, count=1)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), pc)
                self.assertEqual(uc.reg_read(UC_ARM_REG_CPSR), old)
                self.assertEqual(uc.reg_read(UC_ARM_REG_SP), 0x2000)
                self.assertEqual(uc.reg_read(UC_ARM_REG_LR), 0x5678)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0x12345678)

    def test_udf_enters_undefined_mode_with_next_instruction_in_lr(self):
        self.assertTrue(is_permanently_undefined((0xE7FFA5F5).to_bytes(4, 'little'), False))  # udf #0xfa55
        self.assertFalse(is_permanently_undefined((0xE7F000E0).to_bytes(4, 'little'), False))
        self.assertTrue(is_permanently_undefined(bytes([0x01, 0xDE]), True))
        self.assertFalse(is_permanently_undefined(bytes([0x01, 0xDF]), True))  # svc
        uc = self.uc
        for cpsr, pc, lr in ((0x60000010, 0x1000, 0x1004), (0x60000030, 0x2000, 0x2002)):
            uc.reg_write(UC_ARM_REG_CPSR, cpsr)
            uc.reg_write(UC_ARM_REG_PC, pc | (1 if cpsr & 0x20 else 0))
            event = enter_exception(uc, 1)
            self.assertEqual((event['vector'], event['return_address']), (4, lr))
            self.assertEqual(uc.reg_read(UC_ARM_REG_CPSR) & 0xBF, 0x9B)
            self.assertEqual(uc.reg_read(UC_ARM_REG_SPSR), cpsr)
            self.assertEqual(uc.reg_read(UC_ARM_REG_LR), lr)

    def test_timer_compare_is_due_once_per_write_and_respects_wrap(self):
        now = [100]
        from emulator.devices import TimerCompareRegisters
        timer = TimerCompareRegisters(lambda: now[0], 1)
        self.assertFalse(timer.due())
        timer.write(4, 150)
        now[0] = 149
        self.assertFalse(timer.due())
        now[0] = 150
        self.assertTrue(timer.due())
        timer.expire()
        self.assertFalse(timer.due())
        timer.write(4, 120)  # already behind: only after 32-bit wrap
        now[0] = 10000
        self.assertFalse(timer.due())
        self.assertEqual(timer.state()['expirations'], 1)

    def test_pic_diagnostics_allowed_with_newer_pending_request(self):
        device = EarlyInterruptRegisters()
        pic = device.single_pending
        device.write(0x434, 4, 4)  # enable source 27 (bank 1 bit 2)
        pic.request(27)
        self.assertEqual(pic.read_source(4), 27)
        with self.assertRaises(UnsupportedRegister):
            pic.request(27)
        self.assertEqual(pic.read_diagnostic_word(4), 0)
        device.write(0x404, 4, 4)  # acknowledge
        self.assertEqual(device.read(0x4A0, 4), 0x3F)
        pic.request(27)  # next tick arrives while the ISR still logs diagnostics
        self.assertEqual(pic.read_diagnostic_word(4), 0)
        self.assertEqual(pic.read_empty_stack(4), 0)
        self.assertEqual(pic.read_source(4), 27)
        with self.assertRaises(UnsupportedRegister):
            pic.read_empty_stack(4)

    def test_svc_banks_registers_and_guest_restores_user_state(self):
        uc = self.uc
        uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
        uc.reg_write(UC_ARM_REG_SP, 0x3000)
        uc.reg_write(UC_ARM_REG_CPSR, 0x60000010)
        uc.reg_write(UC_ARM_REG_SP, 0x2000)
        uc.reg_write(UC_ARM_REG_LR, 0x1234)
        uc.reg_write(UC_ARM_REG_PC, 0x1004)
        event = enter_exception(uc, 2)
        self.assertEqual(event['vector'], 8)
        self.assertEqual(uc.reg_read(UC_ARM_REG_SP), 0x3000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_LR), 0x1004)
        self.assertEqual(uc.reg_read(UC_ARM_REG_SPSR), 0x60000010)
        uc.mem_write(8, struct.pack('<I', 0xE1B0F00E))  # movs pc, lr
        uc.emu_start(8, 0xFFFF, count=1)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x1004)
        self.assertEqual(uc.reg_read(UC_ARM_REG_CPSR), 0x60000010)
        self.assertEqual(uc.reg_read(UC_ARM_REG_SP), 0x2000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_LR), 0x1234)

    def test_translation_abort_sets_fault_address_and_retries_instruction(self):
        uc = self.uc
        uc.mem_write(0x4000, struct.pack('<I', 0xC02))  # section 0 identity map
        cp_write(uc, 2, 0x4000)
        cp_write(uc, 3, 1)
        cp_write(uc, 1, cp_read(uc, 1) | 1)
        uc.reg_write(UC_ARM_REG_CPSR, 0xA00000D3)
        uc.reg_write(UC_ARM_REG_PC, 0x1000)
        uc.reg_write(UC_ARM_REG_R0, 0xE0001F00)
        decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        decoder.detail = True
        insn = next(decoder.disasm(bytes.fromhex('b413c0e1'), 0x1000))  # strh r1,[r0,#0x34]
        event = enter_exception(uc, 4, insn)
        self.assertEqual(event['fault_address'], 0xE0001F34)
        self.assertEqual(cp_read(uc, 5), 5)
        self.assertEqual(cp_read(uc, 6), 0xE0001F34)
        self.assertEqual(uc.reg_read(UC_ARM_REG_CPSR) & 31, 0x17)
        self.assertEqual(uc.reg_read(UC_ARM_REG_LR), 0x1008)
        uc.mem_write(0x10, struct.pack('<I', 0xE25EF008))  # subs pc,lr,#8
        uc.emu_start(0x10, 0xFFFF, count=1)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x1000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_CPSR), 0xA00000D3)

    def test_coarse_page_fault_preserves_domain_in_fsr(self):
        uc = self.uc
        cp_write(uc, 2, 0x4000)
        cp_write(uc, 1, cp_read(uc, 1) | 1)
        uc.mem_write(0x4000+0xE00*4, struct.pack('<I', 0x8000 | (3 << 5) | 1))
        cp_write(uc, 3, 1 << (3*2))
        self.assertEqual(classify_fault(uc, 0xE0001234)['status'], 0x37)

    def test_postindexed_store_fault_retries_without_early_writeback(self):
        uc = self.uc
        uc.mem_write(0x4000, struct.pack('<2I', 0xC02, 0xC22))
        cp_write(uc, 2, 0x4000)
        cp_write(uc, 3, 1)  # domain 0 enabled, domain 1 disabled
        cp_write(uc, 1, cp_read(uc, 1) | 1)
        uc.reg_write(UC_ARM_REG_CPSR, 0x40000010)  # user, Z=1
        uc.reg_write(UC_ARM_REG_LR, 0x100800)
        uc.reg_write(UC_ARM_REG_R0+3, 0x12345678)
        raw = bytes.fromhex('04308e04')  # streq r3,[lr],#4
        uc.mem_write(0x1000, raw)
        faults = []
        def stop_on_exception(engine, number, user):
            faults.append(number)
            engine.emu_stop()
        hook = uc.hook_add(UC_HOOK_INTR, stop_on_exception)
        uc.emu_start(0x1000, 0x1004)
        uc.hook_del(hook)
        self.assertEqual(faults, [4])
        self.assertEqual(uc.reg_read(UC_ARM_REG_LR), 0x100800)
        decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        decoder.detail = True
        event = enter_exception(uc, 4, next(decoder.disasm(raw, 0x1000)))
        self.assertEqual(event['fault_address'], 0x100800)
        self.assertEqual(event['status'], 0x19)
        uc.mem_write(0x10, struct.pack('<I', 0xE25EF008))
        uc.emu_start(0x10, 0xFFFF, count=1)  # original architectural return
        self.assertEqual(uc.reg_read(UC_ARM_REG_LR), 0x100800)
        cp_write(uc, 3, 5)  # simulated handler enables domain 1
        uc.emu_start(0x1000, 0x1004)
        self.assertEqual(uc.reg_read(UC_ARM_REG_LR), 0x100804)
        self.assertEqual(bytes(uc.mem_read(0x800, 4)), struct.pack('<I', 0x12345678))

    def test_domain_abort_on_pop_preserves_dacr_and_original_user_stack(self):
        uc = self.uc
        cp_write(uc, 2, 0x4000)
        cp_write(uc, 1, cp_read(uc, 1) | 1)
        uc.mem_write(0x4000+0xE00*4, struct.pack('<I', 0x8000 | (15 << 5) | 1))
        cp_write(uc, 3, 0x10000001)  # domain 14 enabled, domain 15 disabled
        uc.reg_write(UC_ARM_REG_CPSR, 0x20000010)
        uc.reg_write(UC_ARM_REG_SP, 0xE0001F00)
        uc.reg_write(UC_ARM_REG_PC, 0x1000)
        decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        decoder.detail = True
        insn = next(decoder.disasm(bytes.fromhex('0600bde8'), 0x1000))
        event = enter_exception(uc, 4, insn)
        self.assertEqual(event['fault_address'], 0xE0001F00)
        self.assertEqual(cp_read(uc, 5), 0xFB)
        self.assertEqual(cp_read(uc, 3), 0x10000001)
        uc.reg_write(UC_ARM_REG_CPSR, 0x20000010)
        self.assertEqual(uc.reg_read(UC_ARM_REG_SP), 0xE0001F00)

    def test_conditional_arm_and_thumb_multiple_transfer_addresses(self):
        uc = self.uc
        uc.reg_write(UC_ARM_REG_R0, 0x10003000)
        uc.reg_write(UC_ARM_REG_R0+1, 0x10004000)
        arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        arm.detail = thumb.detail = True
        store = next(arm.disasm(bytes.fromhex('0c50a028'), 0x1000))
        load = next(thumb.disasm(bytes.fromhex('01c9'), 0x2000))
        self.assertEqual(effective_address(uc, store), 0x10003000)
        self.assertEqual(effective_address(uc, load), 0x10004000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0x10003000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0+1), 0x10004000)

    def test_multiple_store_into_unmapped_section_reports_first_untranslated_word(self):
        uc = self.uc
        cp_write(uc, 2, 0x4000)
        cp_write(uc, 3, 1)
        cp_write(uc, 1, cp_read(uc, 1) | 1)
        # Section 0x086 maps; 0x087 has no descriptor (demand-paged by the guest pager).
        uc.mem_write(0x4000 + 0x086*4, struct.pack('<I', 0x08600000 | (3 << 10) | 2))
        uc.mem_write(0x4000 + 0x087*4, struct.pack('<I', 0))
        uc.reg_write(UC_ARM_REG_R0, 0x086FFFF8)
        arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        arm.detail = True
        store = next(arm.disasm(bytes.fromhex('0c50a0e8'), 0x1000))  # stm r0!, {r2, r3, ip, lr}
        self.assertEqual(effective_address(uc, store), 0x08700000)
        conditional = next(arm.disasm(bytes.fromhex('0c50a028'), 0x1000))  # stmhs r0!, {...}
        self.assertEqual(effective_address(uc, conditional), 0x08700000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0x086FFFF8)
        # A crossing whose every word translates (a permission split) stays unsupported.
        uc.mem_write(0x4000 + 0x087*4, struct.pack('<I', 0x08700000 | (3 << 10) | 2))
        with self.assertRaises(ValueError):
            effective_address(uc, store)
        decrement = next(arm.disasm(bytes.fromhex('0c5020e9'), 0x1000))  # stmdb r0!, {...}
        uc.mem_write(0x4000 + 0x087*4, struct.pack('<I', 0))
        uc.reg_write(UC_ARM_REG_R0, 0x08700008)
        with self.assertRaises(ValueError):
            effective_address(uc, decrement)

    def test_thumb_register_offset_abort_uses_sum_without_register_changes(self):
        uc = self.uc
        uc.reg_write(UC_ARM_REG_CPSR, 0x30)
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_R0+1, 0x184)
        thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        thumb.detail = True
        insn = next(thumb.disasm(bytes.fromhex('4250'), 0x1B0870C))
        self.assertEqual(effective_address(uc, insn), 0x184)
        uc.reg_write(UC_ARM_REG_R0, 0xFFFFFF00)
        self.assertEqual(effective_address(uc, insn), 0x84)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0xFFFFFF00)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0+1), 0x184)
        arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        arm.detail = True
        shifted = next(arm.disasm(bytes.fromhex('012180e7'), 0x1000))
        with self.assertRaises(ValueError):
            effective_address(uc, shifted)

    def test_thumb_register_offset_abort_routes_to_guest_vector(self):
        uc = self.uc
        uc.mem_write(0x4000, struct.pack('<I', 0xC02))
        cp_write(uc, 2, 0x4000)
        cp_write(uc, 3, 1)
        cp_write(uc, 1, cp_read(uc, 1) | 1)
        uc.reg_write(UC_ARM_REG_PC, 0x1000)
        uc.reg_write(UC_ARM_REG_CPSR, 0x30)
        uc.reg_write(UC_ARM_REG_R0, 0xE0000000)
        uc.reg_write(UC_ARM_REG_R0+1, 0x184)
        decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        decoder.detail = True
        insn = next(decoder.disasm(bytes.fromhex('4250'), 0x1000))
        event = enter_exception(uc, 4, insn)
        self.assertEqual(event['fault_address'], 0xE0000184)
        self.assertEqual(cp_read(uc, 5), 5)
        self.assertEqual(cp_read(uc, 6), 0xE0000184)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x10)
        uc.mem_write(0x10, struct.pack('<I', 0xE25EF008))
        uc.emu_start(0x10, 0xFFFF, count=1)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), 0x1000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_CPSR), 0x30)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0xE0000000)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0+1), 0x184)


class RegisterTests(unittest.TestCase):
    def test_timer_compare_writes_do_not_create_implicit_status_or_interrupts(self):
        strict = SlowCounter(lambda: 256)
        strict.write(0x4C4, 4, 123)
        with self.assertRaises(UnsupportedRegister):
            strict.read(0x4C0, 4)
        for bit in (0,1):
            device = SlowCounter(lambda:256, timer_write_status_bit0=bit)
            with self.assertRaises(UnsupportedRegister):
                device.read(0x4C0, 4)
            device.write(0x4C4, 4, 456)
            self.assertEqual(device.read(0x4C0, 4), bit)
            with self.assertRaises(UnsupportedRegister):
                device.read(0x4C0, 4)
            with self.assertRaises(UnsupportedRegister):
                device.read(0x4C4, 4)
            self.assertFalse(device.state()['timer_compare']['irq_delivery_modeled'])
        with self.assertRaises(ValueError):
            SlowCounter(lambda:0, timer_write_status_bit0=2)

    def test_dmov_start_status_profile_limits_fields_and_fifo_budget(self):
        strict = DMOVBusControl(debug_bit0=0)
        with self.assertRaises(UnsupportedRegister):
            strict.read(0x200, 4, start_status_read=True)
        with self.assertRaises(ValueError):
            DMOVBusControl(start_status_bits=1)
        device = DMOVBusControl(start_status_bits=0x40000000)
        self.assertEqual(device.read(0x200, 4, start_status_read=True), 0x40000000)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x44, 4, discarded_start_fifo=True)
        for _ in range(2):
            device.read(0x40, 4, discarded_start_fifo=True)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x40, 4, discarded_start_fifo=True)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x200, 4)
        blocked = DMOVBusControl(start_status_bits=0xE8000000)
        blocked.read(0x200, 4, start_status_read=True)
        self.assertEqual(blocked.start_drain_remaining, 0)
        self.assertFalse(device.state()['channel_start_status']['hardware_status_generated'])
        indexed = DMOVBusControl(start_status_bits=0x20000000)
        indexed.read(0xE1C, 4, start_status_read=True)
        with self.assertRaises(UnsupportedRegister):
            indexed.read(0x5C, 4, discarded_start_fifo=True)
        indexed.read(0xC5C, 4, discarded_start_fifo=True)
        self.assertIsNone(indexed.start_drain_domain)
        with self.assertRaises(UnsupportedRegister):
            indexed.read(0x1200, 4, start_status_read=True)

    def test_dmov_debug_bit_profile_is_separate_from_control_commands(self):
        strict = DMOVBusControl()
        strict.write(0x280, 4, 2)
        with self.assertRaises(UnsupportedRegister):
            strict.read(0x280, 4, debug_bit0_read=True)
        for bit in (0,1):
            device = DMOVBusControl(debug_bit0=bit)
            self.assertEqual(device.read(0x280, 4, debug_bit0_read=True), bit)
            device.write(0x280, 4, 0, debug_control=True)
            self.assertEqual(device.read(0x280, 4, debug_bit0_read=True), bit)
            with self.assertRaises(UnsupportedRegister):
                device.read(0x280, 4)
            with self.assertRaises(UnsupportedRegister):
                device.write(0x280, 4, 1, debug_control=True)
        with self.assertRaises(ValueError):
            DMOVBusControl(debug_bit0=2)
        control = DMOVBusControl()
        control.write(0x240, 4, 0x8C7, channel_control=True)
        self.assertEqual(control.read(0x240, 4), 0x8C7)
        with self.assertRaises(UnsupportedRegister):
            control.write(0x240, 4, 0x1000, channel_control=True)

    def test_dmov_discarded_channel_reads_require_exact_fixed_sequence(self):
        device = DMOVBusControl()
        with self.assertRaises(UnsupportedRegister):
            device.read(0x200, 4)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x40, 4, discarded_channel_read='result')
        device.read(0x200, 4, discarded_channel_read='status')
        with self.assertRaises(UnsupportedRegister):
            device.read(0x204, 4, discarded_channel_read='status')
        with self.assertRaises(UnsupportedRegister):
            device.read(0x44, 4, discarded_channel_read='result')
        for _ in range(8):
            device.read(0x40, 4, discarded_channel_read='result')
        with self.assertRaises(UnsupportedRegister):
            device.read(0x40, 4, discarded_channel_read='result')
        for offset in (0x200, 0x40, 0x300):
            with self.assertRaises(UnsupportedRegister):
                device.read(offset, 4)
        state = device.state()['channel_probe']
        self.assertEqual((state['status_reads'],state['result_reads'],state['remaining']), (1,8,0))
        self.assertFalse(state['status_value_known'])

    def test_dmov_device_initialization_is_write_only_and_ordered(self):
        device = DMOVBusControl()
        with self.assertRaises(UnsupportedRegister):
            device.write(0x3D0, 4, 0)
        device.write(0x3D0, 4, 0xFFFFFFFF)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x3D0, 4, 0xFFFFFFFF)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x3D0, 4)
        device.write(0x3D0, 4, 0)
        self.assertEqual(device.state()['device_initialization']['commands'], [0xFFFFFFFF,0])
        self.assertFalse(device.state()['device_initialization']['hardware_effects_modeled'])

    def test_dmov_ci_writes_validate_format_and_discarded_reads_are_explicit(self):
        device = DMOVBusControl()
        for value in (0xCF000003, 0xCF000018, 0x00010001, 0xFF000008):
            with self.assertRaises(UnsupportedRegister):
                device.write(0x390, 4, value)
        device.write(0x390, 4, 0xCF000008)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x390, 4)
        self.assertEqual(device.read(0x390, 4, discarded_ci_read=True), 0)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x390, 4, discarded_ci_read=True)
        device.write(0x394, 4, 0)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x394, 4, discarded_ci_read=True)
        self.assertFalse(device.state()['ci_programming']['access_control_effects_modeled'])

    def test_dmov_initial_words_require_explicit_preserved_bits(self):
        strict = AuxiliaryClockInit()
        with self.assertRaises(UnsupportedRegister):
            strict.read(0x838, 4)
        for invalid in (-1, 1, 0x400):
            with self.assertRaises(ValueError):
                AuxiliaryClockInit(dmov_clock_bits=invalid)
        clock = AuxiliaryClockInit(dmov_clock_bits=0x3FC)
        self.assertEqual(clock.read(0x838, 4), 0x3FC)
        clock.write(0x838, 4, 0x3FF)
        with self.assertRaises(UnsupportedRegister):
            clock.write(0x838, 4, 0x400)
        bus = DMOVBusControl()
        with self.assertRaises(UnsupportedRegister):
            bus.read(0x3D8, 4)
        with self.assertRaises(ValueError):
            DMOVBusControl(1)
        bus.write(0x3D8, 4, 0xC0)
        self.assertEqual(bus.read(0x3D8, 4), 0xC0)
        for offset, size, value in ((0x3DC,4,0xC0), (0x3D8,2,0xC0), (0x3D8,4,0xC1)):
            with self.assertRaises(UnsupportedRegister):
                bus.write(offset, size, value)
        self.assertFalse(bus.state()['transfers_modeled'])
        bus.write(0x280, 4, 2)
        bus.write(0x240, 4, 0x8F)
        self.assertEqual(bus.read(0x240, 4), 0x8F)
        for offset in (0x280, 0x2C0):
            with self.assertRaises(UnsupportedRegister):
                bus.read(offset, 4)
        with self.assertRaises(UnsupportedRegister):
            bus.write(0x2A0, 4, 2)
        with self.assertRaises(UnsupportedRegister):
            bus.write(0x240, 4, 0)

    def test_clock_pulse_requires_paired_discarded_reads_and_exact_commands(self):
        device = AuxiliaryClockInit()
        with self.assertRaises(UnsupportedRegister):
            device.read(0xC, 4)
        with self.assertRaises(UnsupportedRegister):
            device.write(0xC, 4, 1)
        for _ in range(2):
            self.assertEqual(device.read(0xC, 4, discarded_pulse=True), 0)
            with self.assertRaises(UnsupportedRegister):
                device.read(0xC, 4, discarded_pulse=True)
            with self.assertRaises(UnsupportedRegister):
                device.write(0xC, 4, 0)
            device.write(0xC, 4, 1)
            device.read(0xC, 4, discarded_pulse=True)
            device.write(0xC, 4, 0)
        self.assertEqual(device.state()['reset_pulse']['commands'], [1,0,1,0])
        with self.assertRaises(UnsupportedRegister):
            device.read(0xC, 4)

    def test_mao_irq_profile_does_not_seed_enable_or_pending_status(self):
        strict = SlowCounter(lambda: 0)
        for offset in (0x328, 0x32C, 0x324, 0x31C):
            with self.assertRaises(UnsupportedRegister):
                strict.read(offset, 4)
        seeded = SlowCounter(lambda: 0, mao_irq_word=0xFFFFFFFF)
        self.assertEqual(seeded.read(0x32C, 4), 0xFFFFFFFF)
        seeded.write(0x324, 4, 0)
        self.assertEqual(seeded.read(0x324, 4), 0)
        seeded.write(0x320, 4, 0xFFFFFFFF)
        for offset in (0x320, 0x31C):
            with self.assertRaises(UnsupportedRegister):
                seeded.read(offset, 4)
        with self.assertRaises(ValueError):
            SlowCounter(lambda: 0, mao_irq_word=0x100000000)
        self.assertFalse(seeded.mao_interrupt.state()['pending_state_modeled'])

    def test_mao_initialization_retains_control_without_fabricating_status(self):
        device = SlowCounter(lambda: 0)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x338, 4)
        device.write(0x338, 4, 0x38185F7F)
        self.assertEqual(device.read(0x338, 4), 0x38185F7F)
        device.write(0x310, 4, 0x80)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x310, 4)
        for offset, size, value in ((0x318,4,0), (0x310,2,0x80), (0x350,4,0)):
            with self.assertRaises(UnsupportedRegister):
                device.write(offset, size, value)
        self.assertFalse(device.state()['mao_initialization']['hardware_effects_modeled'])

    def test_gpio_interrupt_configuration_requires_writes_and_never_invents_status(self):
        device = EarlyInterruptRegisters(gpio_setup=True)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x5B4, 4)
        device.write(0x5B4, 4, 0xFFFFFFFF)
        self.assertEqual(device.read(0x5B4, 4), 0xFFFFFFFF)
        device.write(0x58C, 4, 0xFFFFFFFF)
        for offset in (0x58C, 0x5DC):
            with self.assertRaises(UnsupportedRegister):
                device.read(offset, 4)
        secondary = SecondaryPICRegisters()
        secondary.write(0x5BC, 4, 0xFFFFFFFF)
        self.assertEqual(secondary.read(0x5BC, 4), 0xFFFFFFFF)
        with self.assertRaises(UnsupportedRegister):
            secondary.read(0x5E4, 4)
        self.assertFalse(secondary.gpio_interrupt.state()['pending_state_modeled'])

    def test_pic_trigger_words_are_unknown_until_seeded_or_written(self):
        strict = EarlyInterruptRegisters()
        for offset in (0x460, 0x464, 0x468, 0x470):
            with self.assertRaises(UnsupportedRegister):
                strict.read(offset, 4)
        strict.write(0x468, 4, 4)
        self.assertEqual(strict.read(0x468, 4), 4)
        seeded = EarlyInterruptRegisters(pic_trigger_word=0xFFFFFFFF)
        self.assertEqual(seeded.read(0x470, 4), 0xFFFFFFFF)
        with self.assertRaises(ValueError):
            EarlyInterruptRegisters(pic_trigger_word=0x100000000)
        with self.assertRaises(UnsupportedRegister):
            seeded.read(0x468, 2)
        with self.assertRaises(UnsupportedRegister):
            seeded.write(0x468, 4, -1)
        self.assertFalse(seeded.state()['pic_trigger']['irq_delivery_modeled'])
        secondary = SecondaryPICRegisters(0)
        secondary.write(0x5F4, 4, 1)
        self.assertEqual(secondary.read(0x5F4, 4), 1)
        for offset in (0x5EC, 0x5F0, 0x574, 0x578):
            with self.assertRaises(UnsupportedRegister):
                secondary.read(offset, 4)
        for offset in (0x5F0, 0x578):
            secondary.write(offset, 4, 0)
            self.assertEqual(secondary.read(offset, 4), 0)
        for offset in (0x5EC, 0x574):
            secondary.write(offset, 4, 0xFFFFFFFF)
            with self.assertRaises(UnsupportedRegister):
                secondary.read(offset, 4)
        with self.assertRaises(UnsupportedRegister):
            secondary.read(0x588, 4)  # GPIO bank 6 IN: no level without a hypothesis
        keys = SecondaryPICRegisters(0, gpio_bank6_input=3)
        self.assertEqual(keys.read(0x588, 4), 3)
        self.assertEqual(keys.state()['gpio_bank6'], dict(input_bits_hypothesis=3, reads=1))
        with self.assertRaises(UnsupportedRegister):
            keys.read(0x588, 2)

    def test_pic_group_latches_and_priorities_reject_unknown_state(self):
        device = EarlyInterruptRegisters()
        for offset in (0x454, 0x438, 0x458):
            with self.assertRaises(UnsupportedRegister):
                device.read(offset, 4)
            device.write(offset, 4, 0)
            self.assertEqual(device.read(offset, 4), 0)
        device.write(0x424, 4, 0xFFFFFFFF)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x424, 4)
        for offset in (0x4B0, 0x520, 0x578):
            device.write(offset, 4, 7)
            self.assertEqual(device.config[offset], 7)
            with self.assertRaises(UnsupportedRegister):
                device.write(offset, 4, 8)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x57C, 4, 0)
        self.assertFalse(device.state()['pic_groups']['pending_state_modeled'])

    def test_pic_control_requires_explicit_bits_and_tracks_guest_writes(self):
        strict = EarlyInterruptRegisters()
        with self.assertRaises(UnsupportedRegister):
            strict.read(0x46C, 4)
        for invalid in (-1, 1, 8):
            with self.assertRaises(ValueError):
                EarlyInterruptRegisters(pic_control_bits=invalid)
        device = EarlyInterruptRegisters(pic_control_bits=6)
        self.assertEqual(device.read(0x46C, 4), 6)
        for value in (7, 7, 7):
            device.write(0x46C, 4, value)
        self.assertEqual(device.state()['pic_control']['write_history'], [7, 7, 7])
        self.assertFalse(device.state()['pic_control']['irq_delivery_modeled'])
        for size, value in ((2, 0), (4, 8)):
            with self.assertRaises(UnsupportedRegister):
                device.write(0x46C, size, value)
    def test_cgc_banks_require_explicit_initial_state_and_limit_offsets(self):
        strict = ClockCGCRegisters(0x90000000)
        with self.assertRaises(UnsupportedRegister):
            strict.read(0x494, 4)
        for invalid in (-1, 0x100000000):
            with self.assertRaises(ValueError):
                ClockCGCRegisters(0x90000000, invalid)
        seeded = ClockCGCRegisters(0x90000000, 0xFFFFFFFF)
        self.assertEqual(seeded.read(0x494, 4), 0xFFFFFFFF)
        seeded.write(0x494, 4, 0xFFFFFFFC)
        self.assertEqual(seeded.read(0x494, 4), 0xFFFFFFFC)
        with self.assertRaises(UnsupportedRegister):
            seeded.read(0x490, 4)
        with self.assertRaises(UnsupportedRegister):
            seeded.write(0x494, 2, 0)
        full = ClockCGCRegisters(0x90001000)
        full.write(0x40, 4, 2)
        full.write(0x910, 4, 0)
        with self.assertRaises(UnsupportedRegister):
            full.write(0x40, 4, 0)
        self.assertFalse(seeded.state()['gate_effects_modeled'])

    def test_clock_gate_init_accepts_only_observed_discard_then_write(self):
        device = ClockGateInit()
        with self.assertRaises(UnsupportedRegister):
            device.write(0xD08, 4, 1)
        for offset, size in ((0xD04, 4), (0xD08, 2)):
            with self.assertRaises(UnsupportedRegister):
                device.read(offset, size)
        self.assertEqual(device.read(0xD08, 4), 0)
        with self.assertRaises(UnsupportedRegister):
            device.write(0xD08, 4, 0)
        device.write(0xD08, 4, 1)
        self.assertEqual(device.state()['written_value'], 1)
        self.assertFalse(device.state()['gate_effects_modeled'])
        with self.assertRaises(UnsupportedRegister):
            device.read(0xD08, 4)
        with self.assertRaises(UnsupportedRegister):
            device.write(0xD08, 4, 1)

    def test_clock_inversion_words_require_explicit_initial_state(self):
        strict = ClockInversionRegisters()
        with self.assertRaises(UnsupportedRegister):
            strict.read(0x124, 4)
        strict.write(0x124, 4, 0x400000)
        self.assertEqual(strict.read(0x124, 4), 0x400000)
        with self.assertRaises(UnsupportedRegister):
            strict.read(0x128, 4)
        with self.assertRaises(ValueError):
            ClockInversionRegisters(0x100000000)
        for offset, size, value in ((0x120, 4, 0), (0x124, 2, 0), (0x124, 4, -1)):
            with self.assertRaises(UnsupportedRegister):
                strict.write(offset, size, value)
        device = EarlyInterruptRegisters(clock_inversion_word=0)
        device.write(0x128, 4, 0x40)
        self.assertEqual(device.read(0x128, 4), 0x40)
        self.assertFalse(device.state()['clock_inversion']['physical_inversion_modeled'])

    def test_mclk_divider_profile_masks_initial_bits_and_preserves_writes(self):
        strict = MCLKRegisters(0)
        with self.assertRaises(UnsupportedRegister):
            strict.read(0x118, 4)
        for invalid in (-1, 1, 0xC0000000):
            with self.assertRaises(ValueError):
                MCLKRegisters(divider_bits=invalid)
        device = EarlyInterruptRegisters(mclk_divider_bits=0x3FFFFFC0)
        self.assertEqual(device.read(0x118, 4), 0x3FFFFFC0)
        device.write(0x118, 4, 0x3FFFFFFF)
        self.assertEqual(device.read(0x118, 4), 0x3FFFFFFF)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x118, 4, 0xC0000000)
        self.assertEqual(device.state()['mclk']['divider_bits_hypothesis'], 0x3FFFFFC0)

    def test_memory_refresh_records_full_writes_without_status(self):
        device = MemoryRefreshRegisters()
        device.write(0x24, 4, 29)
        self.assertEqual(device.state()['programmed_value'], 29)
        self.assertFalse(device.state()['dram_retention_modeled'])
        with self.assertRaises(UnsupportedRegister):
            device.read(0x24, 4)
        for offset, size, value in ((0x20, 4, 0), (0x24, 2, 1), (0x24, 4, -1)):
            with self.assertRaises(UnsupportedRegister):
                device.write(offset, size, value)

    def test_mclk_initial_state_is_explicit_and_writes_are_preserved(self):
        clock = MCLKRegisters()
        with self.assertRaises(UnsupportedRegister):
            clock.read(0x104, 4)
        clock.write(0x104, 4, 0x12345678)
        self.assertEqual(clock.read(0x104, 4), 0x12345678)
        with self.assertRaises(UnsupportedRegister):
            clock.read(0x108, 4)
        profile = EarlyInterruptRegisters(mclk_initial_word=0)
        with self.assertRaises(UnsupportedRegister):
            profile.read(0x13C, 4)
        profile.write(0x13C, 4, 36)
        self.assertEqual(profile.read(0x13C, 4), 36)
        profile.write(0x200, 4, 1)
        profile.write(0x200, 4, 0)
        self.assertEqual(profile.state()['mclk']['switch_commands'], [1, 0])
        with self.assertRaises(UnsupportedRegister):
            profile.read(0x200, 4)
        with self.assertRaises(UnsupportedRegister):
            profile.write(0x200, 4, 2)
        for offset in (0x104, 0x108, 0x21C):
            self.assertEqual(profile.read(offset, 4), 0)
            profile.write(offset, 4, offset)
            self.assertEqual(profile.read(offset, 4), offset)
        for offset, size, value in ((0x100, 4, 0), (0x104, 2, 0), (0x104, 4, -1)):
            with self.assertRaises(UnsupportedRegister):
                clock.write(offset, size, value)
        with self.assertRaises(ValueError):
            MCLKRegisters(0x100000000)

    def test_clock_pause_counts_requests_without_fabricated_status(self):
        device = EarlyInterruptRegisters()
        device.write(0x220, 4, 1260)
        device.write(0x220, 4, 684)
        pause = device.state()['clock_pause']
        self.assertEqual((pause['writes'], pause['total_requested_units'], pause['last_value']),
                         (2, 1944, 684))
        self.assertFalse(pause['stall_modeled'])
        with self.assertRaises(UnsupportedRegister):
            device.read(0x220, 4)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x220, 2, 1)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x220, 4, 0)

    def test_pll_registers_report_programmed_modes_without_fabricated_lock(self):
        pll = PLLRegisters()
        with self.assertRaises(UnsupportedRegister):
            pll.read(0x30, 4)
        for value in (2, 6, 7, 0):
            pll.write(0x30, 4, value)
            self.assertEqual(pll.read(0x30, 4), value)
        pll.write(0x34, 4, 0x12345678)
        self.assertEqual(pll.read(0x34, 4), 0x12345678)
        for offset, size, value in ((0x30, 4, 16), (0x48, 4, 0), (0x34, 2, 0)):
            with self.assertRaises(UnsupportedRegister):
                pll.write(offset, size, value)
        with self.assertRaises(UnsupportedRegister):
            pll.read(0x38, 4)
        with self.assertRaises(ValueError):
            PLLRegisters(16)
        state = pll.state()
        self.assertEqual([item['value'] for item in state['mode_history']], [2, 6, 7, 0])
        self.assertFalse(state['lock_status_modeled'])
        self.assertFalse(state['frequencies_modeled'])
        device = EarlyInterruptRegisters(pll_initial_mode=0)
        device.write(0x84, 4, 7)
        self.assertEqual(device.read(0x84, 4), 7)

    def test_auxiliary_clock_init_does_not_invent_status_or_repeat_operations(self):
        device = AuxiliaryClockInit()
        with self.assertRaises(UnsupportedRegister):
            device.write(0, 4, 0xFFFFFFFF)
        self.assertEqual(device.read(0, 4), 0)
        with self.assertRaises(UnsupportedRegister):
            device.read(0, 4)
        with self.assertRaises(UnsupportedRegister):
            device.write(0, 4, 0)
        device.write(0, 4, 0xFFFFFFFF)
        self.assertEqual(device.state()['written_value'], 0xFFFFFFFF)
        self.assertFalse(device.state()['reset_value_known'])
        with self.assertRaises(UnsupportedRegister):
            device.read(0, 4)
        with self.assertRaises(UnsupportedRegister):
            device.write(0, 4, 0xFFFFFFFF)

    def test_auxiliary_clear_requires_verified_read_before_control_readback(self):
        device = AuxiliaryClockInit()
        with self.assertRaises(UnsupportedRegister):
            device.read(0, 4, discarded_clear=True)
        device.read(0, 4)
        device.write(0, 4, 0xFFFFFFFF)
        with self.assertRaises(UnsupportedRegister):
            device.write(0, 4, 0)
        with self.assertRaises(UnsupportedRegister):
            device.read(0, 4)
        self.assertEqual(device.read(0, 4, discarded_clear=True), 0)
        device.write(0, 4, 0)
        self.assertEqual(device.state()['written_value'], 0)
        self.assertTrue(device.state()['clear_written'])
        self.assertEqual(device.read(0, 4), 0)
        device.write(0, 4, 0x10)
        self.assertEqual(device.read(0, 4), 0x10)
        self.assertTrue(device.state()['control_readback_modeled'])
        with self.assertRaises(UnsupportedRegister):
            device.read(0, 4, discarded_clear=True)
        with self.assertRaises(UnsupportedRegister):
            device.write(0, 2, 0)

    def test_auxiliary_clock_parameters_require_a_full_prior_write(self):
        device = AuxiliaryClockInit()
        with self.assertRaises(UnsupportedRegister):
            device.read(0x48, 4)
        for offset, value in ((0x48, 0x3B0), (0x4C, 3), (0x50, 4), (0x54, 5)):
            device.write(offset, 4, value)
            self.assertEqual(device.read(offset, 4), value)
        device.write(0x48, 4, (device.read(0x48, 4) & 0x3FF98) + 0x46)
        self.assertEqual(device.read(0x48, 4), (0x3B0 & 0x3FF98) + 0x46)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x94, 4)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x04, 4, 0)
        device.write(0x8C, 4, 0)
        device.write(0x58, 4, 0)
        self.assertEqual(device.read(0x8C, 4), 0)
        self.assertEqual(device.read(0x58, 4), 0)

    def test_auxiliary_clock94_profile_preserves_only_explicit_bits(self):
        strict = AuxiliaryClockInit()
        with self.assertRaises(UnsupportedRegister):
            strict.read(0x94, 4)
        for invalid in (-1, 0x40000, 0x80000, 0xC0000000):
            with self.assertRaises(ValueError):
                AuxiliaryClockInit(invalid)
        device = AuxiliaryClockInit(0x3FF3FFFF)
        self.assertEqual(device.read(0x94, 4), 0x3FF3FFFF)
        device.write(0x94, 4, 0x3FF7FFFF)
        self.assertEqual(device.read(0x94, 4), 0x3FF7FFFF)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x94, 4, 0x80000000)
        device.write(0xBC, 4, 1)
        device.write(0xBC, 4, 0)
        self.assertEqual(device.state()['switch_commands'], [1, 0])
        with self.assertRaises(UnsupportedRegister):
            device.read(0xBC, 4)
        with self.assertRaises(UnsupportedRegister):
            device.write(0xBC, 4, 2)

    def test_auxiliary_clock90_profile_is_unknown_by_default(self):
        strict = AuxiliaryClockInit(0)
        with self.assertRaises(UnsupportedRegister):
            strict.read(0x90, 4)
        for invalid in (-1, 0x10000, 0x200000, 0x80000000):
            with self.assertRaises(ValueError):
                AuxiliaryClockInit(control90_bits=invalid)
        device = AuxiliaryClockInit(control90_bits=0x18FFFF)
        self.assertEqual(device.read(0x90, 4), 0x18FFFF)
        device.write(0x90, 4, 0x200000)
        self.assertEqual(device.read(0x90, 4), 0x200000)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x90, 4, 0x800000)

    def test_auxiliary_clock04_profile_is_unknown_by_default_and_two_bits_wide(self):
        strict = AuxiliaryClockInit()
        with self.assertRaises(UnsupportedRegister):
            strict.read(4, 4)
        with self.assertRaises(UnsupportedRegister):
            strict.write(4, 4, 2)
        for invalid in (-1, 4, 0x80000000):
            with self.assertRaises(ValueError):
                AuxiliaryClockInit(control04_bits=invalid)
        device = AuxiliaryClockInit(control04_bits=1)
        self.assertEqual(device.read(4, 4), 1)
        device.write(4, 4, 3)
        self.assertEqual(device.read(4, 4), 3)
        for invalid in (4, 0xFFFFFFFF):
            with self.assertRaises(UnsupportedRegister):
                device.write(4, 4, invalid)
        with self.assertRaises(UnsupportedRegister):
            device.read(4, 2)
        state = device.state()
        self.assertEqual((state['control04_bits_hypothesis'], state['control04_value']), (1, 3))
        self.assertEqual(state['control04_writes'], [3])

    def test_clock_boot_profile_is_bounded_and_unknown_by_default(self):
        clock = ClockBootControl()
        with self.assertRaises(UnsupportedRegister):
            clock.read(0, 4)
        clock.write(4, 4, 0xFFFFFFFF)
        self.assertEqual(clock.read(4, 4), 0xFFFFFFFF)
        for invalid in (-1, 1, 0x80000000):
            with self.assertRaises(ValueError):
                ClockBootControl(invalid)
        profile = ClockBootControl(0x160000)
        self.assertEqual(profile.read(0, 4), 0x160000)
        self.assertEqual(profile.read(4, 4), 0)
        for offset, size, value in ((8, 4, 0), (0, 2, 0), (0, 4, 0x100000000)):
            with self.assertRaises(UnsupportedRegister):
                profile.write(offset, size, value)
        device = EarlyInterruptRegisters(clock_boot_bits=0)
        device.write(0, 4, 0x7FE9FFFF)
        device.write(4, 4, 0x3FFFF)
        self.assertEqual(device.read(0, 4), 0x7FE9FFFF)
        self.assertEqual(device.read(4, 4), 0x3FFFF)
        with self.assertRaises(UnsupportedRegister):
            device.read(8, 4)

    def test_misc_clock_control_requires_initial_state_and_preserves_writes(self):
        clock = MiscClockControl()
        with self.assertRaises(UnsupportedRegister):
            clock.read(4)
        clock.write(4, 0x1FD)
        self.assertEqual(clock.read(4), 0x1FD)
        seeded = EarlyInterruptRegisters(clock_misc_reset=0x1FF)
        self.assertEqual(seeded.read(0x14, 4), 0x1FF)
        seeded.write(0x14, 4, seeded.read(0x14, 4) & 0x1F7)
        self.assertEqual(seeded.read(0x14, 4), 0x1F7)
        self.assertFalse(seeded.state()['misc_clock']['frequencies_modeled'])
        with self.assertRaises(ValueError):
            MiscClockControl(0x200)
        with self.assertRaises(UnsupportedRegister):
            clock.write(4, 0x200)
        with self.assertRaises(UnsupportedRegister):
            clock.read(2)
        with self.assertRaises(UnsupportedRegister):
            seeded.read(0x18, 4)
        with self.assertRaises(UnsupportedRegister):
            seeded.read(0x228, 4)
        seeded.write(0x228, 4, 1)
        self.assertEqual(seeded.read(0x228, 4), 1)
        with self.assertRaises(UnsupportedRegister):
            seeded.read(0x228, 2)
        with self.assertRaises(UnsupportedRegister):
            seeded.write(0x22C, 4, 0)
        with self.assertRaises(UnsupportedRegister):
            seeded.read(0xA4, 4)
        seeded.write(0xA4, 4, 0x1D580000)
        self.assertEqual(seeded.read(0xA4, 4), 0x1D580000)

    def test_gpio_drive_requires_explicit_initial_state_and_masks_reserved_bits(self):
        unknown = GPIODriveStrength()
        with self.assertRaises(UnsupportedRegister):
            unknown.read(0xAAC, 4)
        unknown.write(0xAAC, 4, 0x1234567)
        self.assertEqual(unknown.read(0xAAC, 4), 0x1234567)
        seeded = GPIODriveStrength(7)
        self.assertEqual(seeded.read(0xAAC, 4), 0x77777777)
        self.assertEqual(seeded.read(0xAE0, 4), 0x7777)
        for offset, size, value in ((0xAAC, 4, 8), (0xAE0, 4, 0x10000),
                                    (0xAAC, 2, 0), (0xAE4, 4, 0)):
            with self.assertRaises(UnsupportedRegister):
                seeded.write(offset, size, value)
        with self.assertRaises(ValueError):
            GPIODriveStrength(8)
        with self.assertRaises(ValueError):
            EarlyInterruptRegisters(gpio_drive_reset=0)
        device = EarlyInterruptRegisters(gpio_setup=True, gpio_drive_reset=0)
        self.assertEqual(device.read(0xAAC, 4), 0)
        device.write(0xAAC, 4, 0x76543210)
        self.assertEqual(device.read(0xAAC, 4), 0x76543210)
        self.assertEqual(device.state()['gpio_drive']['reset_code_hypothesis'], 0)

    def test_gpio_config_is_indexed_and_rejects_unproven_operations(self):
        port = GPIOConfigPort()
        with self.assertRaises(UnsupportedRegister):
            port.write(4, 4, 0x12)
        port.write(0, 4, 3)
        port.write(4, 4, 0x16)
        port.write(0, 4, 8)
        port.write(4, 4, 0x21)
        port.write(0, 4, 3)
        port.write(4, 4, 0)
        self.assertEqual(port.state()['config'], {3: 0, 8: 0x21})
        for offset, size, value in ((0, 4, 108), (4, 4, 64), (0, 2, 1), (8, 4, 0)):
            with self.assertRaises(UnsupportedRegister):
                port.write(offset, size, value)
        disabled = EarlyInterruptRegisters()
        with self.assertRaises(UnsupportedRegister):
            disabled.write(0x920, 4, 0)
        device = EarlyInterruptRegisters(gpio_setup=True)
        device.write(0x920, 4, 0)
        device.write(0x924, 4, 1)
        self.assertEqual(device.state()['gpio_config']['config'], {0: 1})
        with self.assertRaises(UnsupportedRegister):
            device.read(0x924, 4)
        secondary = SecondaryGPIORegisters()
        secondary.write(0x430, 4, 40)
        secondary.write(0x434, 4, 0x19)
        self.assertEqual(secondary.state()['config'], {40: 0x19})
        with self.assertRaises(UnsupportedRegister):
            secondary.read(0x434, 4)
        with self.assertRaises(UnsupportedRegister):
            secondary.read(0x400, 4)
        secondary.write(0x400, 4, 0x1234)
        self.assertEqual(secondary.read(0x400, 4), 0x1234)
        device.write(0x910, 4, 0x12345678)
        self.assertEqual(device.read(0x910, 4), 0x12345678)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x934, 4)  # external input is not the output latch
        with self.assertRaises(UnsupportedRegister):
            secondary.write(0x440, 4, 0)

    def test_nand_status_starts_idle_and_clears_on_group3_write(self):
        disabled = EarlyInterruptRegisters()
        with self.assertRaises(UnsupportedRegister):
            disabled.read(0x488, 4)
        device = EarlyInterruptRegisters(nand_controller=True)
        device.write(0x414, 4, 0xFFFFFFFF)  # HAL_pic group clear
        self.assertEqual(device.read(0x488, 4), 0)
        device.nand_status.pending = 0x3
        device.write(0x414, 4, 2)  # flash_nand_ctlr_a_clear_op_status_bit
        self.assertEqual(device.read(0x488, 4), 1)
        self.assertEqual(device.state()['pic_groups']['ack_requests'][0x414]['writes'], 2)
        self.assertEqual(device.state()['nand_status']['first_clears'], [0xFFFFFFFF, 2])

    def test_nand_controller_commands_complete_and_registers_read_back(self):
        from emulator.devices import NANDController, NANDStatus
        with self.assertRaises(ValueError):
            NANDController(NANDStatus(), {0x304: 0})  # command register has no state
        with self.assertRaises(ValueError):
            NANDController(NANDStatus(), {0x200: 0})
        status = NANDStatus()
        nand = NANDController(status, {0x328: 0, 0x320: 0xADBC})
        self.assertEqual(nand.read(0x320, 4), 0xADBC)  # Hynix 0xAD in bits 8..15, device 0xBC
        with self.assertRaises(UnsupportedRegister):
            nand.read(0x330, 4)
        nand.write(0x330, 4, 0x1234)
        self.assertEqual(nand.read(0x330, 4), 0x1234)
        nand.write(0x304, 4, 0)
        self.assertEqual(status.pending, 0)
        nand.write(0x304, 4, 7)
        self.assertEqual(status.pending, 2)
        with self.assertRaises(UnsupportedRegister):
            nand.read(0x304, 4)
        self.assertEqual(nand.state()['commands'], [0, 7])

    def test_erased_nand_returns_ff_words_and_sectors(self):
        from emulator.devices import NANDController, NANDStatus
        nand = NANDController(NANDStatus(), {0x328: 0})
        nand.write(0x300, 4, 0x200)
        nand.write(0x304, 4, 2)  # no array model: no data or status appears
        with self.assertRaises(UnsupportedRegister):
            nand.read(0x324, 4)
        with self.assertRaises(UnsupportedRegister):
            nand.read(0x000, 4)
        nand = NANDController(NANDStatus(), {0x328: 0}, erased=True)
        with self.assertRaises(UnsupportedRegister):
            nand.write(0x304, 4, 2)  # address first
        nand.write(0x300, 4, 0x200)
        nand.write(0x304, 4, 2)
        self.assertEqual((nand.read(0x308, 4), nand.read(0x324, 4)), (0, 0xFFFF))
        with self.assertRaises(UnsupportedRegister):
            nand.read(0x000, 4)  # buffer filled only by a sector read
        nand.write(0x304, 4, 1)
        self.assertEqual(nand.read(0x000, 4), 0xFFFFFFFF)
        self.assertEqual(nand.read(0x20C, 4), 0xFFFFFFFF)
        with self.assertRaises(UnsupportedRegister):
            nand.read(0x002, 4)
        state = nand.state()
        self.assertEqual((state['word_read_count'], state['sector_read_count']), (1, 1))
        self.assertEqual(state['first_word_read_addresses'], [0x200])

    def test_nand_select_test_bit_raises_status_bit1(self):
        with self.assertRaises(ValueError):
            EarlyInterruptRegisters(nand_select_word=2)  # requires the NAND model
        with self.assertRaises(ValueError):
            EarlyInterruptRegisters(nand_controller=True, nand_select_word=0x80)
        device = EarlyInterruptRegisters(nand_controller=True, nand_select_word=2)
        # flash_nand_msm_init: bit 1 clear, set bit 3 (keep 0x77), bit 1 set, clear bit 3.
        self.assertEqual(device.read(0x488, 4) & 2, 0)
        value = device.read(0x380, 4)
        device.write(0x380, 4, (value & 0x77) + 8)
        self.assertEqual(device.read(0x488, 4) & 2, 2)
        device.write(0x380, 4, device.read(0x380, 4) & 0x77)
        self.assertEqual(device.read(0x380, 4), 2)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x380, 4, 0x100)
        self.assertEqual(device.state()['nand_select']['test_pulses'], 1)

    def test_secondary_gpio_input_banks_combine_latches_and_trace_bus5(self):
        with self.assertRaises(UnsupportedRegister):
            SecondaryGPIORegisters().read(0x440, 4)
        gpio = SecondaryGPIORegisters({2: 0, 5: 0})
        with self.assertRaises(UnsupportedRegister):
            gpio.read(0x440, 4)
        gpio.write(0x408, 4, 0x3000)
        gpio.write(0x400, 4, 0x2000)
        self.assertEqual(gpio.read(0x440, 4), 0x2000)
        with self.assertRaises(UnsupportedRegister):
            gpio.read(0x444, 4)
        state = gpio.state()
        self.assertEqual(state['gpio_input'], dict(input_bits_hypothesis={2: 0}, reads=1))
        self.assertIn('bus5_i2c_trace', state)

    def test_qdsp_control_logs_only_observed_word_writes(self):
        from emulator.devices import QDSPControl
        qdsp = QDSPControl()
        for offset, value in ((0, 1), (0x10, 0x3FB), (0, 0)):
            qdsp.write(offset, 4, value)
        self.assertEqual(qdsp.state(), dict(words={0: 0, 0x10: 0x3FB}, writes=[(0, 1), (0x10, 0x3FB), (0, 0)],
                                            write_count=3, dsp_execution_modeled=False,
                                            boot_handshake_modeled=False, boot_pending=False,
                                            boot_events=[], module_commands_modeled=False,
                                            boot_completion_immediate_assumed=False))
        for args in ((4, 4, 0), (0, 2, 0)):
            with self.assertRaises(UnsupportedRegister):
                qdsp.write(*args)
        with self.assertRaises(UnsupportedRegister):
            qdsp.read(0, 4)

    def test_second_reset_word_and_mdsp_clock_status_are_explicit(self):
        with self.assertRaises(UnsupportedRegister):
            EarlyInterruptRegisters().read(0xC, 4)
        device = EarlyInterruptRegisters(clock_reset_c_word=0)
        self.assertEqual(device.read(0xC, 4), 0)
        device.write(0xC, 4, 0x8000)
        self.assertEqual(device.read(0xC, 4), 0x8000)
        self.assertEqual(device.state()['clock_reset_c']['write_history'], [0x8000])
        from emulator.devices import AuxiliaryClockInit
        with self.assertRaises(ValueError):
            AuxiliaryClockInit(mdsp_clocks_off=2)
        aux = AuxiliaryClockInit(mdsp_clocks_off=1)
        self.assertEqual(aux.read(0x9C, 4), 0x4000)
        self.assertEqual(AuxiliaryClockInit(mdsp_clocks_off=0).read(0x9C, 4), 0)
        with self.assertRaises(UnsupportedRegister):
            AuxiliaryClockInit().read(0x9C, 4)

    def test_i2c_status_hypothesis_is_constant_and_counted(self):
        with self.assertRaises(ValueError):
            EarlyInterruptRegisters(i2c_status_word=0x10000)
        with self.assertRaises(UnsupportedRegister):
            EarlyInterruptRegisters().read(0xA4C, 4)
        device = EarlyInterruptRegisters(i2c_status_word=0)
        self.assertEqual([device.read(0xA4C, 4) for _ in range(3)], [0, 0, 0])
        self.assertEqual(device.state()['i2c_status'],
                         dict(word_hypothesis=0, reads=3, data_and_transfers_modeled=False))
        with self.assertRaises(UnsupportedRegister):
            device.read(0xA50, 4)
        with self.assertRaises(UnsupportedRegister):
            device.write(0xA44, 4, 0x12)
        for word in (0x190, 0x01, 0x191, 0x2FF, 0x190, 0x205):
            device.write(0xA44, 4, word)
        log = device.state()['i2c_master_writes']
        self.assertEqual([(t['address'], t['bytes'], t['restarts']) for t in log['transactions']],
                         [(0x48, [0x90, 0x01, 0x91, 0xFF], [2]), (0x48, [0x90, 0x05], [])])
        with self.assertRaises(UnsupportedRegister):
            device.write(0xA44, 4, 0x400)
        with self.assertRaises(UnsupportedRegister):
            EarlyInterruptRegisters().write(0xA44, 4, 0x190)

    def test_flash_type_bit_is_returned_only_for_guarded_read(self):
        with self.assertRaises(ValueError):
            EarlyInterruptRegisters(flash_type_bit0=2)
        device = EarlyInterruptRegisters(flash_type_bit0=1)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x274, 4)  # unguarded read: other bits are unknown
        self.assertEqual(device.read(0x274, 4, flash_type_read=True), 1)
        self.assertEqual(device.state()['flash_type'], dict(bit0_hypothesis=1, reads=1, other_bits_known=False))
        with self.assertRaises(UnsupportedRegister):
            EarlyInterruptRegisters().read(0x274, 4, flash_type_read=True)

    def test_mdp_window_is_byte_granular_with_debug_bus_hypotheses(self):
        with self.assertRaises(ValueError):
            EarlyInterruptRegisters(mdp_debug_bus={0x2C0: 0})  # requires the MDP window
        disabled = EarlyInterruptRegisters()
        with self.assertRaises(UnsupportedRegister):
            disabled.write(0xE0C, 2, 0x1801)
        device = EarlyInterruptRegisters(mdp_registers={0x00: 0}, mdp_debug_bus={0x2C0: 0x31000000})
        device.write(0xE0C, 2, 0x1801)
        self.assertEqual(device.read(0xE0C, 2), 0x1801)
        with self.assertRaises(UnsupportedRegister):
            device.read(0xE0C, 4)  # high half never written or hypothesized
        device.write(0xE20, 2, 0)
        with self.assertRaises(UnsupportedRegister):
            device.read(0xE20, 4)
        # mdp_read_debug_bus: save select, write index, read data, restore select.
        saved = device.read(0xE00, 4)
        device.write(0xE00, 4, 0x2C0)
        self.assertEqual(device.read(0xE40, 4), 0x31000000)
        device.write(0xE00, 4, saved)
        device.write(0xE00, 4, 0x141)
        with self.assertRaises(UnsupportedRegister):
            device.read(0xE40, 4)  # index without hypothesis
        with self.assertRaises(UnsupportedRegister):
            device.write(0xE40, 4, 0)
        state = device.state()['mdp']
        self.assertEqual(state['debug_bus_reads'], [0x2C0])
        self.assertEqual(state['words'][0xC], 0x1801)

    def test_gpio_input_combines_output_latch_with_input_hypothesis(self):
        with self.assertRaises(ValueError):
            EarlyInterruptRegisters(gpio_input_bits={5: 0})  # requires GPIO setup
        with self.assertRaises(ValueError):
            EarlyInterruptRegisters(gpio_setup=True, gpio_input_bits={7: 0})  # no such bank
        device = EarlyInterruptRegisters(gpio_setup=True, gpio_input_bits={5: 0x100})
        with self.assertRaises(UnsupportedRegister):
            device.read(0x940, 4)  # OUT/OE not written yet
        with self.assertRaises(UnsupportedRegister):
            device.read(0x934, 4)  # bank 0 has no hypothesis
        device.write(0x90C, 4, 0x1A0)
        device.write(0x91C, 4, 0x1A7)
        self.assertEqual(device.read(0x940, 4), 0x1A0)  # SDA driven: latch read back
        device.write(0x91C, 4, 0xA7)
        self.assertEqual(device.read(0x940, 4), 0x1A0)  # SDA released: external level 1
        device = EarlyInterruptRegisters(gpio_setup=True, gpio_input_bits={5: 0})
        device.write(0x90C, 4, 0x1A0)
        device.write(0x91C, 4, 0xA7)
        self.assertEqual(device.read(0x940, 4), 0xA0)  # external low: ACK
        state = device.state()['gpio_input']
        self.assertEqual(state['reads'], 1)
        self.assertEqual(state['first_reads'], [dict(bank=5, output_enable=0xA7, value=0xA0)])

    def test_watchdog_service_tracks_kicks_without_resetting_clock(self):
        instructions = [256]
        device = SlowCounter(lambda: instructions[0], watchdog=True)
        device.write(0x40C, 4, 1)
        self.assertEqual(device.read(0x408, 4), 2)
        instructions[0] = 512
        device.write(0x40C, 4, 1)
        self.assertEqual(device.state()['watchdog_kicks'], 2)
        self.assertEqual(device.state()['last_watchdog_kick'], 512)
        self.assertEqual(device.read(0x408, 4), 4)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x40C, 4, 0)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x40C, 4)
        device.write(0x410, 4, 1)  # dog_autokick: auto-kick enable, recorded only
        self.assertEqual(device.state()['watchdog_autokick'], 1)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x410, 4, 2)

    def test_interrupt_shadow_store_and_clock_status_are_explicit(self):
        strict = EarlyInterruptRegisters()
        with self.assertRaises(UnsupportedRegister):
            strict.write(0x260, 4, 0)
        with self.assertRaises(UnsupportedRegister):
            strict.read(0xA00, 4)
        with self.assertRaises(ValueError):
            EarlyInterruptRegisters(clock_a00_bit0=2)
        device = EarlyInterruptRegisters(clock_boot_bits=0, clock_a00_bit0=1)
        device.write(0x260, 4, 6)
        device.write(0x260, 4, 0)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x260, 4)
        self.assertEqual(device.read(0xA00, 4), 1)
        with self.assertRaises(UnsupportedRegister):
            device.write(0xA00, 4, 0)
        state = device.state()
        self.assertEqual(state['shadow_writes']['registers'], {0x260: 0})
        self.assertEqual(state['shadow_writes']['counts'], {0x260: 2})
        self.assertEqual(state['clock_status_a00']['reads'], 1)

    def test_aux_clock_write_only_constant_rejects_other_values_and_reads(self):
        device = AuxiliaryClockInit()
        device.write(0x81C, 4, 1)
        for value in (0, 2):
            with self.assertRaises(UnsupportedRegister):
                device.write(0x81C, 4, value)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x81C, 4)
        self.assertEqual(device.state()['write_only_constants'], {0x81C: 1})

    def test_hw_misc_words_require_hypothesis_and_mask_initial_reads(self):
        strict = AuxiliaryClockInit()
        for offset in (0x808, 0x80C):
            with self.assertRaises(UnsupportedRegister):
                strict.read(offset, 4)
        with self.assertRaises(UnsupportedRegister):
            strict.write(0x808, 4, 0)
        with self.assertRaises(ValueError):
            HwMiscControl(-1)
        device = AuxiliaryClockInit(hw_misc_word=0xFFFFFFFF)
        self.assertEqual(device.read(0x808, 4), 0x00FFCD87)
        self.assertEqual(device.read(0x80C, 4), 0x30000000)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x830, 4)
        self.assertEqual(device.read(0x830, 4, discarded_hw_misc=True), 0)
        device.write(0x830, 4, 0x1A0)
        self.assertEqual(device.read(0x830, 4), 0x1A0)
        device.write(0x808, 4, 0x0FFFEFCF)
        self.assertEqual(device.read(0x808, 4), 0x0FFFEFCF)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x808, 2)
        state = device.state()['hw_misc']
        self.assertEqual((state['discarded_reads'], state['writes']), (1, 2))
        self.assertFalse(state['hardware_effects_modeled'])

    def test_further_constant_stores_accept_only_observed_values(self):
        device = AuxiliaryClockInit()
        for offset in (0x504, 0x5AC):
            device.write(offset, 4, 1)
            with self.assertRaises(UnsupportedRegister):
                device.write(offset, 4, 2)
            with self.assertRaises(UnsupportedRegister):
                device.read(offset, 4)
        counter = SlowCounter(lambda: 0)
        counter.write(0x33C, 4, 0)
        counter.write(0x33C, 4, 4)
        with self.assertRaises(UnsupportedRegister):
            counter.write(0x33C, 4, 5)

    def test_ssbi_channels_require_full_store_and_explicit_busy_status(self):
        channels = SSBIChannels()
        with self.assertRaises(UnsupportedRegister):
            channels.read(0, 4)
        self.assertEqual(channels.read(0, 4, discarded=True), 0)
        channels.write(0, 4, 0x18001)
        with self.assertRaises(UnsupportedRegister):
            channels.read(0, 4, discarded=True)
        self.assertEqual(channels.read(0, 4), 0x18001)
        with self.assertRaises(UnsupportedRegister):
            channels.write(0, 4, 0x20000)
        with self.assertRaises(UnsupportedRegister):
            channels.write(4, 4, 2)
        with self.assertRaises(UnsupportedRegister):
            channels.read(0x14, 4, busy_poll=True)
        with self.assertRaises(UnsupportedRegister):
            channels.write(8, 4, 0x01020000)
        self.assertFalse(channels.owns(0x400))
        self.assertTrue(SSBIChannels(1).read(0x114, 4, busy_poll=True))
        with self.assertRaises(ValueError):
            SSBIChannels(2)
        aux = AuxSSBIChannels()
        for offset, value in ((0x580, 1), (0x584, 1), (0x58C, 1), (0x598, 0x14E5), (0x588, 0x8015),
                              (0x600, 0), (0x604, 7)):
            aux.write(offset, 4, value)
        for offset, value in ((0x580, 2), (0x598, 0), (0x600, 1)):
            with self.assertRaises(UnsupportedRegister):
                aux.write(offset, 4, value)
        self.assertFalse(aux.owns(0x5F8))
        with self.assertRaises(UnsupportedRegister):
            aux.read(0x5A0, 4, busy_poll=True)
        self.assertEqual(AuxSSBIChannels(0).read(0x5A0, 4, busy_poll=True), 0)

    def test_sbi_commands_reach_explicit_pmic_registers_only(self):
        with self.assertRaises(ValueError):
            PMICRegisters({0x100: 0})
        channels = SSBIChannels(0)
        channels.write(0, 4, 0x8095)
        with self.assertRaises(UnsupportedRegister):
            channels.write(8, 4, 0x01020000)  # no PMIC model attached
        pmic = PMICRegisters({0x02: 0xB1})
        channels = SSBIChannels(0, pmic)
        with self.assertRaises(UnsupportedRegister):
            channels.write(8, 4, 0x01020000)  # CTL not programmed yet
        channels.write(0, 4, 0x8095)
        with self.assertRaises(UnsupportedRegister):
            channels.read(0x10, 4)
        channels.write(8, 4, 0x01020000)
        with self.assertRaises(UnsupportedRegister):
            channels.read(0x10, 4)  # completion not yet observed
        with self.assertRaises(UnsupportedRegister):
            channels.write(8, 4, 0x01020000)
        self.assertEqual(channels.completion_status(), 0xF)
        with self.assertRaises(UnsupportedRegister):
            channels.completion_status()
        self.assertEqual(channels.read(0x10, 4), 0xB1)
        with self.assertRaises(UnsupportedRegister):
            channels.read(0x10, 4)
        channels.write(8, 4, 0x0040005A)  # write 0x5A to register 0x40
        channels.completion_status()
        channels.write(8, 4, 0x01400000)
        channels.completion_status()
        self.assertEqual(channels.read(0x10, 4), 0x5A)
        with self.assertRaises(UnsupportedRegister):
            channels.write(8, 4, 0x01410000)  # unknown register stops
        for bad in (0x02010000, 0x01020001, 0x0000FF00):
            fresh = SSBIChannels(0, PMICRegisters({0x02: 0}))
            fresh.write(0, 4, 0x8095)
            with self.assertRaises(UnsupportedRegister):
                fresh.write(8, 4, bad)
        state = pmic.state()
        self.assertEqual(state['registers'][0x40], 0x5A)
        self.assertEqual([e['address'] for e in state['read_log']], [0x02, 0x40])

    def test_external_raw_port_writes_do_not_create_status_or_change_selected_register(self):
        device = ExternalCoPorts({7: 0xA5})
        device.write(4, 1, 7)
        device.write(0, 1, 0x80)
        device.write(2, 1, 0x12)
        device.write(2, 1, 0x34)
        self.assertEqual(device.read(6, 1), 0xA5)
        self.assertEqual(device.state()['port_write_counts'], {4: 1, 0: 1, 2: 2})
        self.assertFalse(device.state()['command_effects_modeled'])
        for offset in (0, 2):
            with self.assertRaises(UnsupportedRegister):
                device.read(offset, 1)

    def test_external_co_register_hypotheses_are_sparse_and_opt_in(self):
        initial = {7: 0}
        device = ExternalCoPorts(initial)
        initial[7] = 0xFF
        with self.assertRaises(UnsupportedRegister):
            device.read(6, 1)
        device.write(4, 1, 7)
        self.assertEqual(device.read(6, 1), 0)
        device.write(6, 1, 0xA5)
        self.assertEqual(device.read(6, 1), 0xA5)
        device.write(4, 1, 8)
        with self.assertRaises(UnsupportedRegister):
            device.read(6, 1)
        device.write(6, 1, 0x12)
        self.assertEqual(device.read(6, 1), 0x12)
        with self.assertRaises(UnsupportedRegister):
            device.read(0, 1)  # port status is separate from the byte register map
        self.assertEqual(device.state()['initial_register_hypotheses'], {7: 0})
        self.assertTrue(device.state()['readback_modeled'])
        self.assertFalse(device.state()['status_modeled'])
        for bad in ({256: 0}, {-1: 0}, {7: 256}, {7: -1}):
            with self.assertRaises(ValueError):
                ExternalCoPorts(bad)

    def test_external_co_byte_ports_record_pairs_and_reject_unknown_state(self):
        device = ExternalCoPorts()
        with self.assertRaises(UnsupportedRegister):
            device.write(6, 1, 0xA5)
        device.write(4, 1, 7)
        device.write(6, 1, 0xA5)
        device.write(4, 1, 8)
        device.write(6, 1, 0x5A)
        self.assertEqual(device.state()['last_register_writes'], {7: 0xA5, 8: 0x5A})
        self.assertEqual(device.state()['write_history'], [
            dict(offset=4, value=7, selected_address=7), dict(offset=6, value=0xA5, selected_address=7),
            dict(offset=4, value=8, selected_address=8), dict(offset=6, value=0x5A, selected_address=8)])
        for offset in (0, 2, 4, 6):
            with self.assertRaises(UnsupportedRegister):
                device.read(offset, 1)
        for offset, size, value in ((4, 2, 0), (6, 4, 0), (8, 1, 0), (4, 1, -1), (6, 1, 256)):
            with self.assertRaises(UnsupportedRegister):
                device.write(offset, size, value)
        self.assertEqual(device.writes, 4)
        self.assertFalse(device.state()['readback_modeled'])
        self.assertFalse(device.state()['audio_output_modeled'])

    def test_pic_empty_stack_requires_completed_single_request(self):
        device = EarlyInterruptRegisters()
        for phase in ('initial', 'active', 'acknowledged'):
            if phase == 'active':
                device.write(0x434, 4, 4)
                device.single_pending.request(27)
                device.read(0x49C, 4)
            if phase == 'acknowledged':
                device.write(0x404, 4, 4)
            with self.assertRaises(UnsupportedRegister):
                device.read(0x4A8, 4, empty_pic_stack=True)
        device.read(0x4A0, 4)
        self.assertEqual(device.read(0x4A8, 4, empty_pic_stack=True), 0)
        self.assertEqual(device.single_pending.state()['empty_stack_reads'], 1)

    def test_pic_diagnostic_representatives_require_active_request_and_do_not_ack(self):
        device = EarlyInterruptRegisters()
        for offset in (0x4A4, 0x4A8):
            with self.assertRaises(UnsupportedRegister):
                device.read(offset, 4)
        device.write(0x434, 4, 4)
        device.single_pending.request(27)
        device.read(0x49C, 4)
        self.assertEqual(device.read(0x4A4, 4), 0)
        self.assertEqual(device.read(0x4A8, 4), 0)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x4A8, 2)
        state = device.single_pending.state()
        self.assertEqual(state['diagnostic_reads'], 2)
        self.assertEqual((state['pending_source'], state['active_source']), (27, 27))
        self.assertFalse(state['diagnostic_values_known'])
        self.assertEqual(state['acknowledgements'], [])
        device.write(0x404, 4, 4)
        self.assertEqual(device.read(0x4A0, 4), 0x3F)
        self.assertEqual(device.read(0x4A8, 4), 0)  # diagnostic log after retiring this IRQ
        self.assertEqual(device.read(0x4A4, 4), 0)

    def test_pic_single_pending_source_respects_25_26_banks_and_acknowledgement(self):
        device = EarlyInterruptRegisters()
        pending = device.single_pending
        pending.request(28)
        self.assertEqual(pic_source_location(28), (1, 3))
        self.assertFalse(pending.asserted())
        with self.assertRaises(UnsupportedRegister):
            device.read(0x49C, 4)
        device.write(0x430, 4, 1 << 28)  # wrong bank for source 28
        self.assertFalse(pending.asserted())
        device.write(0x434, 4, 8)
        self.assertTrue(pending.asserted())
        self.assertEqual(device.read(0x49C, 4), 28)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x49C, 4)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x4A0, 4)
        device.write(0x430, 4, 0)
        device.write(0x434, 4, 0)  # guest masks IRQs while handling
        device.write(0x400, 4, 8)  # wrong acknowledgement bank
        with self.assertRaises(UnsupportedRegister):
            device.read(0x4A0, 4)
        device.write(0x404, 4, 8)
        self.assertFalse(pending.asserted())
        self.assertEqual(device.read(0x4A0, 4), 0x3F)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x4A0, 4)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x49C, 4)  # current-source read stays unknown after this request is consumed
        self.assertEqual(pending.state()['acknowledgements'], [dict(source=28, bank=1, mask=8)])
        for bad in (-1, 51):
            with self.assertRaises(ValueError):
                pending.request(bad)
        for source in (0, 24, 25, 28, 50):
            bank, bit = pic_source_location(source)
            other = EarlyInterruptRegisters()
            other.write(0x430 + bank*4, 4, 1 << bit)
            other.single_pending.request(source)
            with self.assertRaises(UnsupportedRegister):
                other.read(0x49C, 2)
            self.assertEqual(other.read(0x49C, 4), source)
            with self.assertRaises(UnsupportedRegister):
                other.single_pending.request(source)

    def test_uim_initialization_records_only_known_full_writes(self):
        device = UIMInitializationRegisters()
        for value in (0x50, 4, 0xFFFFFFFF):
            device.write(0x110, 4, value)
        state = device.state()
        self.assertEqual(state['write_history'], [dict(offset=0x110, value=v)
                                                  for v in (0x50, 4, 0xFFFFFFFF)])
        self.assertFalse(state['command_effects_modeled'])
        self.assertFalse(state['card_presence_known'])
        for offset in (0x110, 0x13C, 0x120):
            with self.assertRaises(UnsupportedRegister):
                device.read(offset, 4)
        for offset, size, value in ((0x120, 4, 0), (0x110, 2, 0),
                                    (0x13C, 4, -1), (0x13C, 4, 0x100000000)):
            with self.assertRaises(UnsupportedRegister):
                device.write(offset, size, value)
        self.assertEqual(device.writes, 3)

    def test_i2c_control_halfwords_require_explicit_initial_values(self):
        device = I2CControllerRegisters({0xA: 0x1234})
        self.assertEqual(device.read(0xA, 2), 0x1234)
        with self.assertRaises(UnsupportedRegister):
            device.read(8, 2)
        device.write(8, 2, 0xFFFF)
        self.assertEqual(device.read(8, 2), 0xFFFF)
        self.assertEqual(device.read(0xA, 2), 0x1234)
        for initial in ({0: 0}, {8: -1}, {0xA: 0x10000}):
            with self.assertRaises(ValueError):
                I2CControllerRegisters(initial)
        for offset, size, value in ((8, 4, 0), (0xA, 1, 0), (9, 2, 0),
                                    (8, 2, -1), (8, 2, 0x10000)):
            with self.assertRaises(UnsupportedRegister):
                device.write(offset, size, value)
        with self.assertRaises(UnsupportedRegister):
            device.read(0, 2)  # controller status remains unknown
        self.assertFalse(device.state()['bus_transfers_modeled'])

    def test_i2c_clock_word_accepts_full_writes_without_inventing_reads(self):
        device = EarlyInterruptRegisters()
        for value in (0x730, 0xFFFFFFFF, 0):
            device.write(0xA48, 4, value)
        state = device.state()['i2c_clock_control']
        self.assertEqual(state['write_history'], [0x730, 0xFFFFFFFF, 0])
        self.assertEqual(state['writes'], 3)
        self.assertFalse(state['readback_modeled'])
        self.assertFalse(state['hardware_effects_modeled'])
        with self.assertRaises(UnsupportedRegister):
            device.read(0xA48, 4)
        for offset, size, value in ((0xA48, 1, 0), (0xA48, 2, 0),
                                    (0xA48, 4, -1), (0xA48, 4, 0x100000000),
                                    (0xA4C, 4, 0)):
            with self.assertRaises(UnsupportedRegister):
                device.write(offset, size, value)

    def test_clock_reset_word_is_unknown_until_seeded_or_written(self):
        device = EarlyInterruptRegisters()
        with self.assertRaises(UnsupportedRegister):
            device.read(8, 4)
        for bad in (-1, 0x100000000):
            with self.assertRaises(ValueError):
                EarlyInterruptRegisters(clock_reset_word=bad)
        for size in (1, 2, 8):
            with self.assertRaises(UnsupportedRegister):
                device.write(8, size, 0)
            with self.assertRaises(UnsupportedRegister):
                device.read(8, size)
        device.write(8, 4, 0xFFFFFFFF)
        self.assertEqual(device.read(8, 4), 0xFFFFFFFF)
        state = device.state()['clock_reset_control']
        self.assertIsNone(state['initial_word_hypothesis'])
        self.assertFalse(state['physical_reset_effects_modeled'])

    def test_mddi_host_words_need_hypotheses_and_command_word_is_not_read_back(self):
        with self.assertRaises(UnsupportedRegister):
            EarlyInterruptRegisters().write(0x800, 4, 0x400)
        for bad in ({0: 0}, {0x6A: 0}, {0x100: 0}, {0x68: 1 << 32}):
            with self.assertRaises(ValueError):
                EarlyInterruptRegisters(mddi_registers=bad)
        device = EarlyInterruptRegisters(mddi_registers={0x68: 0})
        self.assertEqual(device.read(0x868, 4), 0)
        with self.assertRaisesRegex(UnsupportedRegister, r'\+0x8c'):
            device.read(0x88C, 4)
        device.write(0x800, 4, 0x400)
        with self.assertRaises(UnsupportedRegister):
            device.read(0x800, 4)
        device.write(0x81C, 4, 0x47EF4)
        self.assertEqual(device.read(0x81C, 4), 0x47EF4)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x81C, 2, 0)
        state = device.state()['mddi_host']
        self.assertEqual(state['commands'], [0x400])
        self.assertEqual((state['reads'], state['writes']), (2, 2))
        self.assertFalse(state['reverse_packet_crc_modeled'])

    def test_mddi_host_int_stat_and_forward_list_completion(self):
        device = EarlyInterruptRegisters(mddi_registers={})
        host = device.mddi_host
        ram = bytearray(0x100)
        host.memory = (lambda a, n: bytes(ram[a - 0x058DD200:a - 0x058DD200 + n]), None)
        self.assertEqual(device.read(0x828, 4), 0)
        device.write(0x800, 4, 0x900)  # LINK_ACTIVE
        self.assertEqual(device.read(0x828, 4), 1)
        device.write(0x81C, 4, 0x47EF4)
        device.write(0x808, 4, 0x058DD280)  # PRI_PTR: list consumed immediately
        self.assertEqual(device.read(0x818, 4), 0x8000)
        self.assertFalse(host.irq_pending())  # PRI_LINK_LIST_DONE not enabled in 0x47EF4
        device.write(0x81C, 4, 0x4FEF4)
        self.assertTrue(host.irq_pending())
        device.write(0x818, 4, 0x8000)  # write-one-to-clear
        self.assertEqual(device.read(0x818, 4), 0)
        self.assertFalse(host.irq_pending())
        with self.assertRaises(UnsupportedRegister):
            device.write(0x828, 4, 0)
        self.assertEqual(host.state()['forward_lists'], [0x058DD280])

    def test_mddi_register_read_request_gets_reverse_response_in_ring(self):
        import struct
        ram = bytearray(0x1000)  # guest RAM window 0x058DD000..
        def read(a, n): return bytes(ram[a - 0x058DD000:a - 0x058DD000 + n])
        def write(a, data): ram[a - 0x058DD000:a - 0x058DD000 + len(data)] = data
        # Forward item observed at 0x058DD280: flags 0x11, header 14 bytes, next 0; read of register 0xBB.
        item = bytes.fromhex('11000e00000000000000000000000000' '0e00920000000180bb000000')
        write(0x058DD280, item)
        device = EarlyInterruptRegisters(mddi_registers={}, mddi_client_registers={0xBB: 0x6464})
        host = device.mddi_host
        host.memory = (read, write)
        device.write(0x820, 4, 0x058DDA00)  # REV_PTR
        device.write(0x824, 4, 0x60)  # REV_SIZE
        device.write(0x808, 4, 0x058DD280)
        self.assertEqual(host.pending_reads, [(0, 0xBB)])
        device.write(0x800, 4, 0x600)  # SEND_REV_ENCAP
        packet = read(0x058DDA00, 20)
        self.assertEqual(struct.unpack('<HHHHI', packet[:12]), (0x12, 0x92, 0, 0xC001, 0xBB))
        self.assertEqual(struct.unpack_from('<I', packet, 0xE)[0], 0x6464)  # data word read by the driver at +0xE
        self.assertEqual(device.read(0x844, 4), 1)
        self.assertEqual(device.read(0x818, 4) & 4, 4)
        self.assertEqual(host.client_reads, [dict(client=0, register=0xBB, value=0x6464)])
        strict = EarlyInterruptRegisters(mddi_registers={}, mddi_client_registers={})
        strict.mddi_host.memory = (read, write)
        strict.write(0x820, 4, 0x058DDA00)
        strict.write(0x824, 4, 0x60)
        strict.write(0x808, 4, 0x058DD280)
        with self.assertRaisesRegex(UnsupportedRegister, 'Unknown MDDI client register 0xbb'):
            strict.write(0x800, 4, 0x600)

    def test_hw_revision_word_is_explicit_and_read_only(self):
        with self.assertRaises(UnsupportedRegister):
            EarlyInterruptRegisters().read(0xA40, 4)
        with self.assertRaises(ValueError):
            EarlyInterruptRegisters(hw_revision_word=1 << 32)
        device = EarlyInterruptRegisters(hw_revision_word=0x100C00E1)
        self.assertEqual(device.read(0xA40, 4), 0x100C00E1)
        with self.assertRaises(UnsupportedRegister):
            device.read(0xA40, 2)
        with self.assertRaises(UnsupportedRegister):
            device.write(0xA40, 4, 0)
        state = device.state()['hw_revision']
        self.assertEqual((state['reads'], state['version'], state['part_number']), (1, 1, 0xC0))

    def test_adie_control_requires_hypothesis_and_reads_back_writes(self):
        strict = EarlyInterruptRegisters()
        with self.assertRaises(UnsupportedRegister):
            strict.read(0xA04, 4)
        with self.assertRaises(UnsupportedRegister):
            strict.write(0xA34, 4, 1)
        with self.assertRaises(ValueError):
            AdieControl(0x1000)  # bit 12 is replaced by the firmware, not preserved
        device = EarlyInterruptRegisters(adie_a04_bits=0x20)
        old = device.read(0xA04, 4)
        self.assertEqual(old, 0x20)
        device.write(0xA04, 4, (old & 0x3EFBF) + 0x1000)
        self.assertEqual(device.read(0xA04, 4), 0x1020)
        with self.assertRaises(UnsupportedRegister):
            device.read(0xA34, 4)
        self.assertEqual(device.read(0xA34, 4, discarded_adie=True), 0)
        device.write(0xA34, 4, 1)
        with self.assertRaises(UnsupportedRegister):
            device.write(0xA34, 4, 2)
        state = device.state()['adie_control']
        self.assertEqual((state['reads'], state['writes'], state['discarded_reads']), (2, 2, 1))
        self.assertFalse(state['analog_effects_modeled'])

    def test_aux_sbi_channel_two_transfers_reach_bbrx(self):
        strict = AuxSSBIChannels(0)
        with self.assertRaises(UnsupportedRegister):
            strict.write(0x610, 4, 0x10)  # no BBRX hypothesis: transfers stay unsupported
        bbrx = BbrxRegisters({0x01: 3})
        aux = AuxSSBIChannels(0, bbrx)
        aux.write(0x5D8, 4, 0x8095)  # channel 2 control shadow (+8), slave 0
        with self.assertRaises(UnsupportedRegister):
            aux.write(0x5E0, 4, 0x01010000)  # command without 0x610/0x60C arming
        aux.write(0x610, 4, 0x10)
        aux.write(0x60C, 4, 0x10)
        aux.write(0x5E0, 4, 0x01010000)
        self.assertEqual(aux.read(0x614, 4), 0x10)
        self.assertEqual(aux.read(0x5EC, 4), 3)
        with self.assertRaises(UnsupportedRegister):
            aux.read(0x5EC, 4)  # read byte consumed once
        aux.write(0x610, 4, 0x10)
        aux.write(0x60C, 4, 0x10)
        aux.write(0x5E0, 4, 0x00520042)  # write 0x42 to register 0x52
        self.assertEqual(aux.read(0x614, 4), 0x10)
        self.assertEqual(bbrx.values[0x52], 0x42)
        aux.write(0x610, 4, 0x10)
        aux.write(0x60C, 4, 0x10)
        with self.assertRaisesRegex(UnsupportedRegister, 'Unknown BBRX register 0x02'):
            aux.write(0x5E0, 4, 0x01020000)
        aux2 = AuxSSBIChannels(0, bbrx)
        aux2.write(0x5B0, 4, 0x8095)
        aux2.write(0x610, 4, 8)
        aux2.write(0x60C, 4, 8)
        with self.assertRaises(UnsupportedRegister):
            aux2.write(0x5B8, 4, 0x01010000)  # channel 1 of this layout has no known slave
        state = aux.state()
        self.assertEqual((state['commands'], state['status_reads'], state['data_reads']), (2, 2, 1))

    def test_sbi_channel_one_goes_to_adie_not_pmic(self):
        pmic = PMICRegisters({0x02: 0xB0}, fill=0)
        channels = SSBIChannels(0, pmic)
        self.assertIsInstance(channels.adie, AdieRegisters)
        for base in (0, 0x100):
            channels.write(base, 4, 0x18001)
        channels.command(0x108, 4, 0x00300080)
        channels.completion_status()
        self.assertEqual(channels.adie.values, {0x30: 0x80})
        self.assertEqual((pmic.writes, pmic.values[0x30]), (0, 0))
        with self.assertRaisesRegex(UnsupportedRegister, 'Unknown ADIE register 0x31'):
            channels.command(0x108, 4, 0x01310000)
        with self.assertRaises(UnsupportedRegister):
            SSBIChannels(0, pmic).command(0x208, 4, 0x01020000)

    def test_pmic_fill_is_explicit_and_listed_registers_override_it(self):
        with self.assertRaises(ValueError):
            PMICRegisters(fill=0x100)
        pmic = PMICRegisters({0x02: 0xB0}, fill=0x11)
        self.assertEqual(pmic.read(0, 0x02), 0xB0)
        self.assertEqual(pmic.read(0, 0xFF), 0x11)
        pmic.write(0, 0x40, 0x5A)
        self.assertEqual(pmic.read(0, 0x40), 0x5A)
        state = pmic.state()
        self.assertEqual(state['fill_hypothesis'], 0x11)
        self.assertEqual(state['registers'], {0x40: 0x5A})

    def test_unknown_registers_do_not_behave_like_ram(self):
        device = EarlyInterruptRegisters()
        with self.assertRaises(UnsupportedRegister):
            device.read(0x49C, 4)
        with self.assertRaises(UnsupportedRegister):
            device.write(0xB34, 4, 2)
        with self.assertRaises(UnsupportedRegister):
            device.write(0x520, 2, 0)

    def test_counter_allows_stable_double_read_and_advances(self):
        instructions = [128]
        counter = SlowCounter(lambda: instructions[0])
        self.assertEqual(counter.read(0x408, 4), 1)
        instructions[0] += 2
        self.assertEqual(counter.read(0x408, 4), 1)
        instructions[0] += 128
        self.assertEqual(counter.read(0x408, 4), 2)
        with self.assertRaises(UnsupportedRegister):
            counter.write(0x408, 4, 0)
