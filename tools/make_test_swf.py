"""Generate a tiny SWF 8 test movie for the phone's Flash player.

Stage 240x400, 4 fps. A coloured rectangle, a text field bound to the variable `msg`
(device font `_sans`), and ActionScript 1 bytecode: frame 2 increments `n` and sets
msg = TEXT + n, frame 3 jumps back to frame 2. A growing number proves that our own
code runs, not just that a picture is shown.

Usage: python tools/make_test_swf.py OUT.swf [TEXT]
"""
import struct
import sys

TWIP = 20


class Bits:
    def __init__(self):
        self.bits = []

    def u(self, value, n):
        self.bits += [(value >> (n - 1 - i)) & 1 for i in range(n)]

    def s(self, value, n):
        self.u(value & ((1 << n) - 1), n)

    def data(self):
        b = self.bits + [0] * (-len(self.bits) % 8)
        return bytes(int("".join(map(str, b[i:i + 8])), 2) for i in range(0, len(b), 8))


def nbits(*values):
    return max(max(abs(v).bit_length() for v in values) + 1, 1)


def rect(xmin, xmax, ymin, ymax):
    w = Bits()
    n = nbits(xmin, xmax, ymin, ymax)
    w.u(n, 5)
    for v in (xmin, xmax, ymin, ymax):
        w.s(v, n)
    return w.data()


def tag(code, body=b""):
    if len(body) < 63:
        return struct.pack("<H", code << 6 | len(body)) + body
    return struct.pack("<HI", code << 6 | 63, len(body)) + body


def string(text):
    return text.encode("utf-8") + b"\0"


def matrix(x, y):
    w = Bits()
    w.u(0, 1)  # no scale
    w.u(0, 1)  # no rotate
    n = nbits(x, y)
    w.u(n, 5)
    w.s(x, n)
    w.s(y, n)
    return w.data()


def rectangle_shape(shape_id, x0, y0, x1, y1, rgb):
    body = struct.pack("<H", shape_id) + rect(x0, x1, y0, y1)
    body += bytes([1, 0x00]) + bytes(rgb)  # one solid fill
    body += bytes([0])  # no line styles
    w = Bits()
    w.u(1, 4)  # NumFillBits
    w.u(0, 4)  # NumLineBits
    # Style change: move to (x0, y0), fill style 1.
    w.u(0, 1)
    w.u(0b00011, 5)  # StateFillStyle1 | StateMoveTo
    n = nbits(x0, y0)
    w.u(n, 5)
    w.s(x0, n)
    w.s(y0, n)
    w.u(1, 1)
    for dx, dy in ((x1 - x0, 0), (0, y1 - y0), (x0 - x1, 0), (0, y0 - y1)):
        n = max(nbits(dx, dy), 2)
        w.u(1, 1)  # edge
        w.u(1, 1)  # straight
        w.u(n - 2, 4)
        w.u(0, 1)  # not general line
        if dx:
            w.u(0, 1)  # horizontal
            w.s(dx, n)
        else:
            w.u(1, 1)  # vertical
            w.s(dy, n)
    w.u(0, 6)  # end of shape
    return tag(2, body + w.data())


def push(*items):
    body = b""
    for item in items:
        if isinstance(item, int):
            body += b"\x07" + struct.pack("<i", item)
        else:
            body += b"\x00" + string(item)
    return b"\x96" + struct.pack("<H", len(body)) + body


GET, SET, ADD2, END = b"\x1c", b"\x1d", b"\x47", b"\x00"


def main():
    out = sys.argv[1]
    text = sys.argv[2] if len(sys.argv) > 2 else "SKY test, frame "
    w, h = 240 * TWIP, 400 * TWIP
    tags = tag(69, struct.pack("<I", 0))  # FileAttributes: AS1/2, local
    tags += tag(9, bytes([0x10, 0x20, 0x40]))  # background
    tags += rectangle_shape(1, 20 * TWIP, 40 * TWIP, 220 * TWIP, 160 * TWIP, (0xFF, 0x80, 0x00))
    font = struct.pack("<H", 2) + bytes([0, 0]) + bytes([5]) + b"_sans" + struct.pack("<HH", 0, 2)
    tags += tag(48, font)  # DefineFont2: device font, no glyphs
    edit = struct.pack("<H", 3) + rect(10 * TWIP, 230 * TWIP, 200 * TWIP, 300 * TWIP)
    edit += bytes([0x80 | 0x40 | 0x20 | 0x08 | 0x04 | 0x01, 0x10])
    edit += struct.pack("<HH", 2, 20 * TWIP) + bytes([0xFF, 0xFF, 0xFF, 0xFF])
    edit += string("msg") + string(text + "0")
    tags += tag(37, edit)
    tags += tag(26, bytes([0x06]) + struct.pack("<HH", 1, 1) + matrix(0, 0))
    tags += tag(26, bytes([0x06]) + struct.pack("<HH", 2, 3) + matrix(0, 0))
    tags += tag(12, push("n", 0) + SET + END) + tag(1)
    frame2 = push("n", "n") + GET + push(1) + ADD2 + SET
    frame2 += push("msg", text, "n") + GET + ADD2 + SET + END
    tags += tag(12, frame2) + tag(1)
    tags += tag(12, b"\x81\x02\x00\x01\x00\x06" + END) + tag(1)  # GotoFrame(1) + Play: back to frame 2
    tags += tag(0)
    header = rect(0, w, 0, h) + struct.pack("<HH", 4 << 8, 3)
    body = header + tags
    data = b"FWS" + bytes([8]) + struct.pack("<I", 8 + len(body)) + body
    open(out, "wb").write(data)
    print("%s: %d bytes" % (out, len(data)))


if __name__ == "__main__":
    main()
