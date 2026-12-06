"""Read-only probe of the Pantech IM-U590S over WinUSB (interface MI_03).

1. Dump device + configuration descriptors.
2. Send Qualcomm DIAG command 0x00 (VERNO_F, version request) and print the reply.

Requires: pip install pyusb libusb-package; MI_03 bound to WinUSB with a
DeviceInterfaceGUIDs value (see Pantech_IM-U590S_research.md, section 2.2).
Sends nothing but the version request.
"""
import sys
import time

import libusb_package
import usb.core
import usb.util

VID, PID, DIAG_IF = 0x10A9, 0x1103, 3


def crc16_x25(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF


def hdlc_encode(payload: bytes) -> bytes:
    crc = crc16_x25(payload)
    raw = payload + bytes([crc & 0xFF, crc >> 8])
    out = bytearray()
    for b in raw:
        if b in (0x7D, 0x7E):
            out += bytes([0x7D, b ^ 0x20])
        else:
            out.append(b)
    out.append(0x7E)
    return bytes(out)


def hdlc_decode(frame: bytes) -> tuple[bytes, bool]:
    body = frame.rstrip(b"\x7e")
    out = bytearray()
    esc = False
    for b in body:
        if esc:
            out.append(b ^ 0x20)
            esc = False
        elif b == 0x7D:
            esc = True
        else:
            out.append(b)
    payload, crc = bytes(out[:-2]), out[-2] | (out[-1] << 8)
    return payload, crc16_x25(payload) == crc


def hexdump(data: bytes) -> str:
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {i:04x}  {hx:<48}  {asc}")
    return "\n".join(lines)


assert hdlc_encode(b"\x00") == bytes.fromhex("0078f07e"), "CRC self-test failed"

backend = libusb_package.get_libusb1_backend()
dev = usb.core.find(idVendor=VID, idProduct=PID, backend=backend)
if dev is None:
    sys.exit("device 10a9:1103 not found")

print("=== Device descriptor")
print(dev._str())
for attr in ("manufacturer", "product", "serial_number"):
    try:
        print(f"  {attr}: {getattr(dev, attr)!r}")
    except Exception as e:  # string reads can fail through usbccgp
        print(f"  {attr}: <{e}>")

print("\n=== Configuration")
cfg = dev.get_active_configuration()
print(cfg)

intf = cfg[(DIAG_IF, 0)]
ep_out = usb.util.find_descriptor(intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_OUT)
ep_in = usb.util.find_descriptor(intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == usb.util.ENDPOINT_IN)
print(f"\n=== DIAG candidate MI_{DIAG_IF:02d}: OUT {ep_out.bEndpointAddress:#04x}, IN {ep_in.bEndpointAddress:#04x}")

usb.util.claim_interface(dev, DIAG_IF)
try:
    # drain anything pending
    try:
        while True:
            junk = bytes(ep_in.read(4096, timeout=200))
            print(f"(drained {len(junk)} bytes)\n{hexdump(junk)}")
    except usb.core.USBTimeoutError:
        pass

    req = hdlc_encode(b"\x00")
    print(f"\n>>> VERNO request: {req.hex(' ')}")
    ep_out.write(req, timeout=1000)

    buf = bytearray()
    deadline = time.time() + 3
    while time.time() < deadline and not buf.endswith(b"\x7e"):
        try:
            buf += bytes(ep_in.read(4096, timeout=1000))
        except usb.core.USBTimeoutError:
            break
    if not buf:
        print("<<< no reply")
        sys.exit(1)

    print(f"<<< {len(buf)} bytes raw:\n{hexdump(bytes(buf))}")
    payload, ok = hdlc_decode(bytes(buf))
    print(f"\nCRC {'OK' if ok else 'BAD'}, cmd {payload[0]:#04x}")
    if payload[0] == 0x00 and len(payload) >= 1 + 11 + 8 + 11 + 8 + 8 + 1 + 1:
        p = payload[1:]
        f = lambda a, n: p[a:a + n].decode("ascii", "replace")
        print(f"  comp_date : {f(0, 11)!r}")
        print(f"  comp_time : {f(11, 8)!r}")
        print(f"  rel_date  : {f(19, 11)!r}")
        print(f"  rel_time  : {f(30, 8)!r}")
        print(f"  ver_dir   : {f(38, 8)!r}")
        print(f"  scm       : {p[46]}")
        print(f"  mob_cai_rev: {p[47]}, mob_model: {p[48] if len(p) > 48 else '?'}")
        if len(p) > 50:
            print(f"  mob_firm_rev: {p[49] | (p[50] << 8)}")
        if len(p) > 51:
            print(f"  rest      : {p[51:].hex(' ')}")
    elif payload[0] in (0x13, 0x14, 0x15):
        print("  phone rejected the command (bad cmd / bad parm / bad len)")
finally:
    usb.util.release_interface(dev, DIAG_IF)
    usb.util.dispose_resources(dev)
