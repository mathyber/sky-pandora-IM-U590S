"""Minimal Qualcomm DIAG client for the Pantech IM-U590S over WinUSB (interface MI_03).

Kept here for the research scripts (tools/diag_peek.py). The maintained version, with
the remote touch and file tools, is qcdiag/ in https://github.com/mathyber/pantech-sky-usb
(driver setup is there too).
"""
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
    out = bytearray()
    for b in payload + bytes([crc & 0xFF, crc >> 8]):
        if b in (0x7D, 0x7E):
            out += bytes([0x7D, b ^ 0x20])
        else:
            out.append(b)
    out.append(0x7E)
    return bytes(out)


def hdlc_decode(frame: bytes) -> bytes:
    out = bytearray()
    esc = False
    for b in frame.rstrip(b"\x7e"):
        if esc:
            out.append(b ^ 0x20)
            esc = False
        elif b == 0x7D:
            esc = True
        else:
            out.append(b)
    if len(out) < 3:
        raise ValueError(f"short frame {frame.hex(' ')}")
    payload, crc = bytes(out[:-2]), out[-2] | (out[-1] << 8)
    if crc16_x25(payload) != crc:
        raise ValueError(f"bad CRC in frame {frame.hex(' ')}")
    return payload


assert hdlc_encode(b"\x00") == bytes.fromhex("0078f07e")


class Diag:
    def __init__(self):
        self.dev = usb.core.find(idVendor=VID, idProduct=PID,
                                 backend=libusb_package.get_libusb1_backend())
        if self.dev is None:
            raise RuntimeError("phone 10a9:1103 not found")
        intf = self.dev.get_active_configuration()[(DIAG_IF, 0)]
        out = usb.util.ENDPOINT_OUT
        self.ep_out = usb.util.find_descriptor(
            intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) == out)
        self.ep_in = usb.util.find_descriptor(
            intf, custom_match=lambda e: usb.util.endpoint_direction(e.bEndpointAddress) != out)
        usb.util.claim_interface(self.dev, DIAG_IF)
        self._rx = bytearray()
        self.drain()

    def close(self):
        usb.util.release_interface(self.dev, DIAG_IF)
        usb.util.dispose_resources(self.dev)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def drain(self):
        self._rx.clear()
        try:
            while True:
                self.ep_in.read(16384, timeout=100)
        except usb.core.USBTimeoutError:
            pass

    def _frame(self, timeout):
        deadline = time.time() + timeout
        while b"\x7e" not in self._rx:
            left = deadline - time.time()
            if left <= 0:
                raise TimeoutError("no DIAG reply")
            try:
                self._rx += bytes(self.ep_in.read(16384, timeout=max(1, int(left * 1000))))
            except usb.core.USBTimeoutError:
                raise TimeoutError("no DIAG reply") from None
        end = self._rx.index(b"\x7e") + 1
        frame = bytes(self._rx[:end])
        del self._rx[:end]
        return frame

    def request(self, payload: bytes, timeout=2.0) -> bytes:
        """Send one DIAG packet; return the reply whose first byte matches or is an error code."""
        self.ep_out.write(hdlc_encode(payload), timeout=1000)
        deadline = time.time() + timeout
        while True:
            frame = self._frame(max(0.05, deadline - time.time()))
            if frame == b"\x7e":
                continue
            reply = hdlc_decode(frame)
            # 0x13 bad cmd, 0x14 bad params, 0x15 bad len, 0x18 bad mode,
            # 0x42 bad SPC mode, 0x47 security locked
            if reply[0] == payload[0] or reply[0] in (0x13, 0x14, 0x15, 0x18, 0x42, 0x47):
                return reply
            if time.time() > deadline:
                raise TimeoutError(f"no matching reply, last {reply.hex(' ')}")
