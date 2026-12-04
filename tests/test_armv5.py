"""Architectural exception banking and real guest return, without phone firmware."""
import struct
import unittest
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_INTR
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_CPSR, UC_ARM_REG_PC,
                               UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_SPSR,
                               UC_ARM_REG_R0)
from emulator.armv5 import enter_exception, cp_read, cp_write, classify_fault, effective_address
from emulator.devices import EarlyInterruptRegisters, SlowCounter, UnsupportedRegister


class ExceptionTests(unittest.TestCase):
    def setUp(self):
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        self.uc.mem_map(0, 0x10000)
        cp_write(self.uc, 1, cp_read(self.uc, 1) & ~((1 << 13) | 1))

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


class RegisterTests(unittest.TestCase):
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
        with self.assertRaises(UnsupportedRegister):
            device.write(0x410, 4, 1)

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
