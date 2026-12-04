"""Bounded physical-entry probe, NOT a working phone/bootloader model.

python -m emulator.run --out analysis/first-run.json
"""
import argparse
from collections import deque
from dataclasses import asdict
import json
from pathlib import Path
import time
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM,
                     UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_INTR)
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_PC,
                               UC_ARM_REG_CPSR, UC_ARM_REG_R0)
from .firmware import Firmware
from .devices import EarlyInterruptRegisters, SlowCounter, UnsupportedRegister
from .armv5 import enter_exception, effective_address


def probe(firmware, limit=20000, seconds=5, ram_regions=(), early_irq=False, timer_setup=False, exceptions=False, slow_counter=False):
    if limit <= 0 or seconds <= 0:
        raise ValueError("Execution budgets must be positive")
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.ctl_set_cpu_model(UC_CPU_ARM_926)
    # Map only ELF-described physical memory, rounded to backend page boundaries.
    pages = set()
    for s in firmware.segments:
        pages.update(range(s.physical & ~4095, (s.physical+s.memory_size+4095) & ~4095, 4096))
    for start, size in ram_regions:
        if start % 4096 or size <= 0 or size % 4096 or start < 0 or start+size > 2**32:
            raise ValueError('RAM must be positive, page aligned, within ARM32')
        pages.update(range(start, start+size, 4096))
    ordered = sorted(pages)
    if ordered:
        start = previous = ordered[0]
        for page in ordered[1:]:
            if page != previous + 4096:
                uc.mem_map(start, previous + 4096 - start)
                start = page
            previous = page
        uc.mem_map(start, previous + 4096 - start)
    for s in firmware.segments:
        if s.file_size:
            uc.mem_write(s.physical, firmware.payload(s))
    # Backend mappings are RWX for observation; ELF permissions are not enforced.
    for s in firmware.segments:
        if bytes(uc.mem_read(s.physical, s.file_size)) != firmware.payload(s):
            raise ValueError("Overlapping ELF payloads disagree")
    report = dict(firmware_sha256=firmware.sha256, firmware=str(firmware.path),
                  backend="Unicorn ARM926", entry_virtual=firmware.entry_virtual,
                  entry_physical=firmware.entry_physical,
                  assumptions=["ELF physical entry, not hardware reset",
                               "Zero initial RAM and registers; CPSR=SVC, IRQ/FIQ masked",
                               "No boot ROM or manually mapped virtual aliases",
                               "ELF physical regions mapped RWX; no permission fidelity"],
                  segments=[asdict(s) for s in firmware.segments],
                  payload_verified=True, instructions=0, system_instructions=[],
                  additional_ram_hypotheses=list(ram_regions),
                  stop="instruction_budget", unmapped=None)
    report['mmio'] = []
    report['exceptions'] = []
    report['assumptions'].append('Exception delivery: SVC and proven translation faults only' if exceptions else 'CPU exceptions stop execution')
    if timer_setup and not early_irq:
        raise ValueError('Timer setup requires the early register window')
    irq = EarlyInterruptRegisters(timer_setup=timer_setup) if early_irq else None
    counter = SlowCounter(lambda: report['instructions']) if slow_counter else None
    if irq:
        report['assumptions'].append('Partial SURF interrupt setup registers; no IRQ delivery')
    if counter:
        report['assumptions'].append('Inferred free-running counter: one tick per 128 observed instructions, uncalibrated')

    def attach_device(device):
        def io_read(engine, offset, size, _):
            event = dict(operation='read', address=device.base+offset, size=size,
                         pc=engine.reg_read(UC_ARM_REG_PC))
            try:
                value = device.read(offset, size)
                event['value'] = value
            except UnsupportedRegister as error:
                event['error'] = str(error)
                report['stop'] = 'unsupported_register'
                engine.emu_stop()
                value = 0
            if len(report['mmio']) < 256:
                report['mmio'].append(event)
            return value

        def io_write(engine, offset, size, value, _):
            event = dict(operation='write', address=device.base+offset, size=size,
                         value=value, pc=engine.reg_read(UC_ARM_REG_PC))
            try:
                device.write(offset, size, value)
            except UnsupportedRegister as error:
                event['error'] = str(error)
                report['stop'] = 'unsupported_register'
                engine.emu_stop()
            if len(report['mmio']) < 256:
                report['mmio'].append(event)

        uc.mmio_map(device.base, device.size, io_read, None, io_write, None)

    for device in (irq, counter):
        if device:
            attach_device(device)
    trace = deque(maxlen=64)
    decoders = {False: Cs(CS_ARCH_ARM, CS_MODE_ARM), True: Cs(CS_ARCH_ARM, CS_MODE_THUMB)}
    for decoder in decoders.values():
        decoder.detail = True
    last_instruction = None
    resume_exception = False
    started = time.monotonic()

    def cp(crn):
        return uc.cpr_read(15, 0, crn, 0, 0, 0, False)

    def instruction_physical(address):
        # Debugger reads use physical addresses even when guest execution uses MMU.
        if not cp(1) & 1:
            return address
        table = cp(2) & 0xFFFFC000
        desc = struct.unpack('<I', uc.mem_read(table + (address >> 20) * 4, 4))[0]
        if desc & 3 == 2:
            return (desc & 0xFFF00000) | (address & 0xFFFFF)
        if desc & 3 == 1:
            small = struct.unpack('<I', uc.mem_read((desc & 0xFFFFFC00) + ((address >> 12) & 255)*4, 4))[0]
            if small & 3 == 1:
                return (small & 0xFFFF0000) | (address & 0xFFFF)
            if small & 3 == 2:
                return (small & 0xFFFFF000) | (address & 4095)
        raise ValueError(f'Unsupported observer translation for {address:#x}: {desc:#x}')

    def instruction(engine, address, size, _):
        nonlocal last_instruction
        report['instructions'] += 1
        thumb = bool(engine.reg_read(UC_ARM_REG_CPSR) & 32)
        try:
            physical = instruction_physical(address)
            raw = bytes(engine.mem_read(physical, size))
        except (UcError, ValueError) as error:
            report['stop'] = 'observer_translation_error'
            report['observer_error'] = str(error)
            engine.emu_stop()
            return
        insn = next(decoders[thumb].disasm(raw, address), None)
        last_instruction = insn
        item = dict(pc=address, physical=physical, bytes=raw.hex(), thumb=thumb,
                    instruction=(insn.mnemonic+' '+insn.op_str) if insn else 'unknown')
        trace.append(item)
        if insn and insn.mnemonic in ('mcr', 'mrc', 'mcrr', 'mrrc'):
            if len(report['system_instructions']) < 100:
                report['system_instructions'].append(item)
        if time.monotonic() - started >= seconds:
            report['stop'] = 'time_budget'
            engine.emu_stop()

    def unmapped(engine, access, address, size, value, _):
        report['stop'] = 'unmapped_memory'
        report['unmapped'] = dict(access=access, address=address, size=size,
                                  value=value, pc=engine.reg_read(UC_ARM_REG_PC),
                                  instruction=trace[-1] if trace else None)
        if last_instruction is not None and last_instruction.address == engine.reg_read(UC_ARM_REG_PC):
            try:
                report['unmapped']['virtual_operand_address'] = effective_address(engine, last_instruction)
            except ValueError:
                pass
        return False

    def interrupt(engine, number, _):
        nonlocal resume_exception
        report['stop'] = 'cpu_exception'
        report['exception'] = number
        report['fault_registers'] = dict(status=cp(5), address=cp(6))
        if exceptions:
            try:
                if len(report['exceptions']) >= 128:
                    raise ValueError('Exception delivery budget exceeded')
                event = enter_exception(engine, number, last_instruction)
                report['exceptions'].append(event)
                resume_exception = True
                report['stop'] = 'instruction_budget'
            except (UcError, ValueError) as error:
                report['exception_adapter_error'] = str(error)
        engine.emu_stop()

    uc.hook_add(UC_HOOK_CODE, instruction)
    uc.hook_add(UC_HOOK_MEM_INVALID, unmapped)
    uc.hook_add(UC_HOOK_INTR, interrupt)
    uc.reg_write(UC_ARM_REG_CPSR, 0xD3)
    try:
        begin = firmware.entry_physical
        while report['instructions'] < limit:
            resume_exception = False
            uc.emu_start(begin, 0xFFFFFFFF, count=limit-report['instructions'])
            if not resume_exception:
                break
            begin = uc.reg_read(UC_ARM_REG_PC) | (1 if uc.reg_read(UC_ARM_REG_CPSR) & 32 else 0)
    except UcError as error:
        report['backend_error'] = str(error)
        if report['stop'] == 'instruction_budget':
            report['stop'] = 'backend_error'
    report['elapsed_seconds'] = time.monotonic() - started
    if irq:
        report['interrupt_device'] = irq.state()
    if counter:
        report['slow_counter'] = counter.state()
    report['cp15'] = dict(control=cp(1), translation_table=cp(2), domain_access=cp(3))
    report['trace_tail'] = list(trace)
    report['registers'] = {f'r{i}': uc.reg_read(UC_ARM_REG_R0+i) for i in range(13)}
    report['registers'].update(pc=uc.reg_read(UC_ARM_REG_PC), cpsr=uc.reg_read(UC_ARM_REG_CPSR))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--firmware', type=Path)
    parser.add_argument('--out', type=Path, default=Path('analysis/first-run.json'))
    parser.add_argument('--instructions', type=int, default=20000)
    parser.add_argument('--seconds', type=float, default=5)
    parser.add_argument('--ram', action='append', default=[], metavar='ADDRESS:SIZE',
                        help='Explicit extra physical RAM hypothesis; integers support 0x')
    parser.add_argument('--early-irq', action='store_true', help='Enable inferred early interrupt setup registers')
    parser.add_argument('--timer-setup', action='store_true', help='Accept observed timer setup write only; requires --early-irq')
    parser.add_argument('--exceptions', action='store_true', help='Deliver SVC and proven ARMv5 translation aborts to guest vectors')
    parser.add_argument('--slow-counter', action='store_true', help='Enable inferred free-running counter with uncalibrated instruction clock')
    args = parser.parse_args()
    path = args.firmware or next(Path('sky-pandora-sources').rglob('*.pdl'))
    regions = [tuple(int(v, 0) for v in item.split(':')) for item in args.ram]
    if any(len(region) != 2 for region in regions):
        parser.error('--ram requires ADDRESS:SIZE')
    result = probe(Firmware(path), args.instructions, args.seconds, regions, args.early_irq, args.timer_setup, args.exceptions, args.slow_counter)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
    print(f"Stop: {result['stop']}; instructions: {result['instructions']}; PC: {result['registers']['pc']:#x}")
    if result['unmapped']:
        print(f"Unmapped: {result['unmapped']['address']:#x}")
    print(f"Report: {args.out}")


if __name__ == '__main__':
    main()
