"""Control the Pantech IM-U590S from the PC: live screen + mouse as touchscreen.

Uses the Pantech MTC service command (DIAG 0xF0) found in the firmware:
  F0 00 00                     screen info (width, height, bpp)
  F0 01 00 x y w h  (u16 LE)   read a screen region, RGB565, 0x14-byte header
  F0 04 00 type x y (u16 LE)   touch: 2 = tap, 4 = pen down, 5 = pen release
See Pantech_IM-U590S_research.md, section 2.3.

Mouse: a short click is a tap; holding (>300 ms) or dragging (>5 px) puts the pen
down at the press point and releases it at the release point (swipe / long press).

Setup: pip install pyusb libusb-package numpy; WinUSB on MI_03 (section 2.2).
usage: python remote_touch.py [--scale N]
"""
import argparse
import queue
import struct
import threading
import time
import tkinter as tk

import numpy as np

from pantech_diag import Diag

TAP, PEN_DOWN, PEN_RELEASE = 2, 4, 5
HOLD_MS, DRAG_PX = 300, 5


def rgb565_to_ppm(px: bytes, w: int, h: int) -> bytes:
    a = np.frombuffer(px, dtype="<u2").reshape(h, w)
    rgb = np.empty((h, w, 3), dtype=np.uint8)
    rgb[..., 0] = (a >> 11) << 3 | (a >> 13)
    rgb[..., 1] = ((a >> 5) & 0x3F) << 2 | ((a >> 9) & 3)
    rgb[..., 2] = (a & 0x1F) << 3 | ((a >> 2) & 7)
    return f"P6 {w} {h} 255\n".encode() + rgb.tobytes()


class Link(threading.Thread):
    """Owns the DIAG connection: sends queued touches first, otherwise grabs frames."""

    def __init__(self):
        super().__init__(daemon=True)
        self.touches = queue.Queue()
        self.frames = queue.Queue(maxsize=1)
        self.status = "connecting…"
        self.size = (240, 400)
        self.stop = threading.Event()

    def run(self):
        while not self.stop.is_set():
            try:
                with Diag() as d:
                    r = d.request(bytes([0xF0, 0x00, 0x00]))
                    if r[0] != 0xF0 or len(r) < 8:
                        raise RuntimeError(f"MTC not supported: {r.hex(' ')}")
                    w, h, bpp = r[3] | r[4] << 8, r[5] | r[6] << 8, r[7]
                    if bpp != 16:
                        raise RuntimeError(f"unexpected {bpp} bpp")
                    self.size = (w, h)
                    self.status = f"connected, {w}×{h}"
                    t0, n = time.time(), 0
                    while not self.stop.is_set():
                        while not self.touches.empty():
                            kind, x, y = self.touches.get()
                            d.request(bytes([0xF0, 0x04, 0x00, kind]) + struct.pack("<2H", x, y))
                        r = d.request(bytes([0xF0, 0x01, 0x00]) + struct.pack("<4H", 0, 0, w, h), timeout=5)
                        if len(r) != 0x14 + w * h * 2:
                            raise RuntimeError(f"bad frame length {len(r)}")
                        try:
                            self.frames.get_nowait()
                        except queue.Empty:
                            pass
                        self.frames.put(r[0x14:])
                        n += 1
                        if time.time() - t0 >= 2:
                            self.status = f"connected, {w}×{h}, {n / (time.time() - t0):.1f} fps"
                            t0, n = time.time(), 0
            except Exception as e:  # unplugged, driver, timeouts: retry
                self.status = f"error: {e} — retrying"
                time.sleep(1)


class App:
    def __init__(self, root, scale):
        self.root, self.scale = root, scale
        self.link = Link()
        w, h = self.link.size
        root.title("IM-U590S remote touch")
        self.canvas = tk.Canvas(root, width=w * scale, height=h * scale, bg="black",
                                highlightthickness=0, cursor="hand2")
        self.canvas.pack()
        self.image_id = self.canvas.create_image(0, 0, anchor="nw")
        self.status = tk.Label(root, anchor="w")
        self.status.pack(fill="x")
        self.photo = None
        self.press = None  # (x, y, time, pen_is_down)
        self.hold_job = None
        self.canvas.bind("<ButtonPress-1>", self.on_press)
        self.canvas.bind("<B1-Motion>", self.on_motion)
        self.canvas.bind("<ButtonRelease-1>", self.on_release)
        self.link.start()
        self.tick()

    def phone_xy(self, event):
        w, h = self.link.size
        x = min(max(event.x // self.scale, 0), w - 1)
        y = min(max(event.y // self.scale, 0), h - 1)
        return x, y

    def pen_down(self):
        if self.press and not self.press[3]:
            x, y, t, _ = self.press
            self.press = (x, y, t, True)
            self.link.touches.put((PEN_DOWN, x, y))
            self.canvas.config(cursor="fleur")

    def on_press(self, event):
        x, y = self.phone_xy(event)
        self.press = (x, y, time.time(), False)
        self.hold_job = self.root.after(HOLD_MS, self.pen_down)

    def on_motion(self, event):
        if self.press and not self.press[3]:
            x, y = self.phone_xy(event)
            if abs(x - self.press[0]) > DRAG_PX or abs(y - self.press[1]) > DRAG_PX:
                self.pen_down()

    def on_release(self, event):
        if self.hold_job:
            self.root.after_cancel(self.hold_job)
            self.hold_job = None
        if not self.press:
            return
        x, y = self.phone_xy(event)
        if self.press[3]:
            self.link.touches.put((PEN_RELEASE, x, y))
        else:
            self.link.touches.put((TAP, self.press[0], self.press[1]))
        self.press = None
        self.canvas.config(cursor="hand2")

    def tick(self):
        try:
            px = self.link.frames.get_nowait()
        except queue.Empty:
            px = None
        if px is not None:
            w, h = self.link.size
            photo = tk.PhotoImage(data=rgb565_to_ppm(px, w, h), format="PPM")
            if self.scale != 1:
                photo = photo.zoom(self.scale)
            self.canvas.config(width=w * self.scale, height=h * self.scale)
            self.canvas.itemconfig(self.image_id, image=photo)
            self.photo = photo
        self.status.config(text=self.link.status)
        self.root.after(30, self.tick)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scale", type=int, default=2, help="window zoom factor (default 2)")
    args = ap.parse_args()
    root = tk.Tk()
    root.resizable(False, False)
    App(root, max(1, args.scale))
    root.mainloop()


if __name__ == "__main__":
    main()
