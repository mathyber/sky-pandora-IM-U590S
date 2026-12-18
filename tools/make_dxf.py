"""Build a minimal SKY native application module (.dxf) from our own Thumb code.

Format: docs/NATIVE_APPS_RU.md. The header layout follows the stopwatch module AB000333;
fields whose meaning is not established keep the stopwatch values.

The application: DxfMain creates the application window object and registers the event
procedure; on the start event (code 1, subcode 1) the procedure creates a window, registers
and shows it and sets its header text; the End key (event 0xA000, key 0x1C) ends the
application; other events go to ax_DefEventProc.

Usage: python tools/make_dxf.py OUT.dxf [APP_ID_HEX] [TITLE]
Needs keystone-engine (pip install keystone-engine).
"""
import struct
import sys

from keystone import KS_ARCH_ARM, KS_MODE_THUMB, Ks

HEADER = 0x6C
T_OFF = 0x20C          # RW offset of the export table pointer (as in the stopwatch)
RW_SIZE = 0x214
WIN_OFF = 0x00         # RW offset of the window id (u16)

# Export table offsets (dxf_export_lib_init table, docs/NATIVE_APPS_RU.md).
API = {
    "ax_RegisterEventProc": 0x000,
    "ax_CreateSWindow": 0x00C,
    "ax_ShowSWindow": 0x010,
    "ax_RegisterSWindow": 0x018,
    "ax_SetSWindowHeaderStr": 0x01C,
    "ax_End": 0x074,
    "ax_DefEventProc": 0x0E0,
    "ax_UpdateLcdRect": 0x0F8,
    "lcd_GetScreenBuffer": 0x1C0,
}

STOPWATCH_HEAD = bytes.fromhex(
    "7d45cda64e46cd0d6c00330300ab010006004000040044080000040000001402"
    "000017000000460000006000000004070000da040000ffff0000000000000101"
    "0108120000000000000000000000000050414e5445434800436f707972696768"
    "742028632920534b59000000"
)

# Resource block of the stopwatch (language directory + strings), kept as is.
STOPWATCH_RES = bytes.fromhex(
    "0200006b6f2200000017000000656e240000003900000000190000000e000000"
    "00220000000e00000000220000000000bdbac5e9bff6c4a10000190000000e00"
    "000000240000000e0000000024000000000053746f7020576174636800"
)


def call(name):
    """Call an export through the table pointer kept at sb+T_OFF; args already in r0-r3/stack."""
    return f"""
    ldr r7, ={T_OFF}
    add r7, r9
    ldr r7, [r7]
    ldr r6, ={API[name]}
    ldr r7, [r7, r6]
    blx r7
"""


def source(title):
    return f"""
init:                       @ r0 = export table
    ldr r1, ={T_OFF}
    add r1, r9
    str r0, [r1]
    bx lr
    .ltorg

dxfmain:
    push {{r4-r7, lr}}
    sub sp, #16
    movs r0, #0
    str r0, [sp]
    str r0, [sp, #4]
    str r0, [sp, #8]
    movs r1, #0
    movs r2, #0
    movs r3, #0
    {call("ax_CreateSWindow")}
    cmp r0, #0
    beq main_out
    adr r1, proc_addr
    ldr r1, [r1]
proc_base:
    add r1, pc              @ Thumb ADD Rd, PC reads this instruction's address + 4
    movs r2, #0
    movs r3, #0
    {call("ax_RegisterEventProc")}
main_out:
    add sp, #16
    pop {{r4-r7, pc}}
    .align 2
proc_addr:
    .word proc - proc_base - 4 + 1
    .ltorg

proc:                       @ r0 = ?, r1 = event {{u16 code, u16 sub, ...}}
    push {{r4-r7, lr}}
    sub sp, #16
    mov r5, r1
    ldrh r2, [r5]
    cmp r2, #1
    bne other
    ldrh r3, [r5, #2]
    cmp r3, #1
    bne default
    movs r0, #4
    str r0, [sp, #8]
    movs r0, #0
    str r0, [sp]
    str r0, [sp, #4]
    movs r1, #0
    movs r2, #0
    movs r3, #0
    {call("ax_CreateSWindow")}
    ldr r4, ={WIN_OFF}
    add r4, r9
    strh r0, [r4]
    {call("ax_RegisterSWindow")}
    ldrh r0, [r4]
    {call("ax_ShowSWindow")}
    ldrh r0, [r4]
    adr r1, title
    {call("ax_SetSWindowHeaderStr")}
    bl paint
    movs r0, #0
    b done
other:
    ldr r3, =0xA000
    cmp r2, r3
    bne default
    ldrh r3, [r5, #2]
    cmp r3, #0x1C
    bne default
    {call("ax_End")}
    movs r0, #0
    b done
default:
    ldr r4, ={WIN_OFF}
    add r4, r9
    ldrh r0, [r4]
    mov r1, r5
    {call("ax_DefEventProc")}
    push {{r0}}
    bl paint
    pop {{r0}}
done:
    add sp, #16
    pop {{r4-r7, pc}}
    .ltorg

paint:                      @ pattern into the screen buffer, rows 120..279, then refresh the window
    push {{r4-r7, lr}}
    movs r0, #0
    {call("lcd_GetScreenBuffer")}
    cmp r0, #0
    beq paint_out
    ldr r1, =240*120*2
    adds r0, r0, r1         @ r0 = row 120
    movs r2, #0             @ y
paint_row:
    movs r3, #0             @ x
paint_px:
    mov r4, r3
    eors r4, r2
    lsls r4, r4, #27
    lsrs r4, r4, #16        @ (x^y)&31 -> red field of RGB565
    mov r5, r3
    lsls r5, r5, #26
    lsrs r5, r5, #21        @ x&63 -> green field
    orrs r4, r5
    strh r4, [r0]
    adds r0, #2
    adds r3, #1
    cmp r3, #240
    blt paint_px
    adds r2, #1
    cmp r2, #160
    blt paint_row
    ldr r4, ={WIN_OFF}
    add r4, r9
    ldrh r0, [r4]
    movs r1, #0
    movs r2, #0
    {call("ax_UpdateLcdRect")}
paint_out:
    pop {{r4-r7, pc}}
    .ltorg
    .align 2
title:
    .asciz "{title}"
    .align 2
"""


def assemble(text):
    ks = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
    # keystone has no symbol table output: find labels by assembling prefixes.
    code, _ = ks.asm(text, 0)
    labels = {}
    for name in ("init", "dxfmain", "proc"):
        cut = text.index(name + ":")
        part, _ = ks.asm(text[:cut] + "\n" + name + ":\n nop\n", 0)
        labels[name] = len(part) - 2
    return bytes(code), labels


def exports(entries):
    out = b""
    for name, off, size in entries:
        raw = name.encode()
        out += bytes([len(raw)]) + raw + struct.pack("<II", off, size)
    return out


def build(app_id, title):
    code, labels = assemble(source(title))
    code += b"\0" * (-len(code) % 4)
    rw_init = b"\0" * 4
    exp = exports([("app_OwnProc", labels["proc"], 0x40), ("DxfMain", labels["dxfmain"], 0x40)])
    head = bytearray(STOPWATCH_HEAD)
    struct.pack_into("<I", head, 0x0A, app_id)
    struct.pack_into("<I", head, 0x16, len(code))
    struct.pack_into("<I", head, 0x1A, len(rw_init))
    struct.pack_into("<I", head, 0x1E, RW_SIZE)
    struct.pack_into("<I", head, 0x22, 0x17)
    struct.pack_into("<I", head, 0x26, len(STOPWATCH_RES) - 0x17)
    struct.pack_into("<I", head, 0x2A, len(exp))
    struct.pack_into("<I", head, 0x2E, labels["init"])
    struct.pack_into("<I", head, 0x32, labels["dxfmain"])
    assert len(head) == HEADER
    return bytes(head) + code + rw_init + STOPWATCH_RES + exp, labels


if __name__ == "__main__":
    app = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0xAB000332
    title = sys.argv[3] if len(sys.argv) > 3 else "Hello from own code"
    data, labels = build(app, title)
    open(sys.argv[1], "wb").write(data)
    print(len(data), "bytes", {k: hex(v) for k, v in labels.items()})
