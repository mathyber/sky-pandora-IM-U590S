"""Live boot window: MDDI panel traffic or an experimental MDP source preview.

Optional companion to emulator.run: probe() behaves identically without an observer.
full-boot shows pixels sent through MDDI; ui-fastpath previews RGB565 images
passed by the guest to mdp_disp_update. MDP DMA is not implemented.
"""
import argparse
import json
import queue
import threading
import time
import tkinter as tk
from pathlib import Path

from .firmware import Firmware
from .mddi_video import decode_packet, write_png
from .profiles import PROFILES
from .mdp_preview import MDP_DISP_UPDATE, capture_frame
from .bootstrap import S0189128_SHA
from .run import KEY_MATRIX, probe
from .led_matrix import LED_COUNT, position as led_position
from .symbols import SymbolTable, return_addresses
from .touch_input import GESTURE_MS, KEY_MS, NEVER, SWIPE_MS, TAP_MS, idle_key, idle_power, idle_press, queue_key, queue_power, queue_tap, read_calibration, screen_to_raw, tap_instructions

SIDE_KEYS = sorted(KEY_MATRIX)
KEY_NAMES = {0x1C: 'громк+', 0x1D: 'громк−', 0x1E: 'камера'}  # side keys, named by the phone owner

PANEL = (240, 400)
# Dot LEDs under the screen: 23 LEDs in five staggered rows of 5, 4, 5, 4, 5 (led_matrix.position).
LED_ROWS = 5
LED_FULL = 0xFF  # driver byte shown at full brightness (scale not established)
SWIPE_MIN_PIXELS = 8  # panel pixels between press and release that make a drag a swipe
# Jewel box (주얼박스): the resistive panel runs on below the LCD. tsc_get_position_limit_check
# clamps Y to 0..579 and tsc_set_pen_down_region calls Y >= 430 a separate region (400..429 is a gap).
# The LED canvas stands for that pad: its height maps onto panel Y 430..579.
PAD_Y = (430, 579)
GESTURE_POINTS = 32  # at most this many raw points per drawn symbol
BACKGROUND = (24, 24, 32)


class IncrementalCanvas:
    """Applies MDDI video packets as they arrive (same continuation rule as mddi_video.assemble)."""

    def __init__(self, size=PANEL):
        self.width, self.height = size
        self.pixels = {}
        self.applied = 0
        self.active_key = self.cursor = None
        self.errors = 0

    def apply(self, packets):
        for packet in packets:
            try:
                decoded = decode_packet(packet)
                key = (decoded['client'], decoded['format'], decoded['attributes'], decoded['window'], decoded['origin'])
                if key == self.active_key:
                    decoded = decode_packet(packet, self.cursor)
                self.active_key, self.cursor = key, decoded['next_cursor']
                for x, y, rgb in decoded['pixels']:
                    if x < self.width and y < self.height:
                        self.pixels[x, y] = rgb
            except ValueError:
                self.errors += 1
            self.applied += 1

    def ppm(self, flip_x):
        row = bytes(BACKGROUND) * self.width
        data = bytearray(row * self.height)
        for (x, y), rgb in self.pixels.items():
            offset = (y * self.width + (self.width - 1 - x if flip_x else x)) * 3
            data[offset:offset+3] = bytes(rgb)
        return b'P6\n%d %d\n255\n' % (self.width, self.height) + bytes(data)

    def apply_frame(self, frame):
        for y in range(frame['height']):
            for x in range(frame['width']):
                offset = (y * frame['width'] + x) * 4
                self.pixels[frame['x'] + x, frame['y'] + y] = tuple(frame['rgba'][offset:offset+3])
        self.active_key = self.cursor = None

    def rgba(self, flip_x):
        data = bytearray(self.width * self.height * 4)
        for (x, y), rgb in self.pixels.items():
            offset = (y * self.width + (self.width - 1 - x if flip_x else x)) * 4
            data[offset:offset+4] = bytes((*rgb, 255))
        return bytes(data)


def describe_stop(report, stack_words, symbols):
    lines = [f"Остановка: {report['stop']}  ·  инструкций: {report['instructions']:,}".replace(',', ' ')]
    registers = report.get('registers', {})
    unsupported = report.get('unsupported_register')
    if unsupported:
        lines.append(f"{unsupported.get('operation', '?')} {unsupported.get('address', 0):#010x}"
                     f"/{unsupported.get('size', '?')}"
                     + (f" = {unsupported['value']:#x}" if 'value' in unsupported else ''))
        lines.append(f"Ошибка: {unsupported.get('error', '')}")
    unmapped = report.get('unmapped')
    if unmapped:
        lines.append(f"Неотображённый доступ: {json.dumps(unmapped, ensure_ascii=False)[:200]}")
    if registers:
        lines.append(f"PC {symbols.describe(registers['pc'])}   LR {symbols.describe(registers['lr'])}")
    callers = return_addresses(stack_words)
    if callers:
        lines.append('')
        lines.append('Цепочка вызовов (эвристика по стеку, сверху — ближайший):')
        lines += [f'  {symbols.describe(address)}' for address in callers]
    if report.get('guest_diagnostics'):
        lines.append('')
        lines.append(f"Диагностика прошивки: {len(report['guest_diagnostics'])} сообщений")
    return '\n'.join(lines)


class Viewer:
    def __init__(self, root, args):
        self.root, self.args = root, args
        self.events = queue.Queue()
        self.canvas_model = IncrementalCanvas()
        self.preview = PROFILES[args.profile].get('display_source') == 'mdp-source'
        self.preview_frames = 0
        self.preview_errors = []
        self.flip_x = tk.BooleanVar(value=not self.preview)
        self.scale = args.scale
        self.started = time.time()
        self.symbols = None
        self.last_tick = None
        self.last_tap = None
        self.dirty = True
        self.taps = queue.Queue()
        self.calibration = None
        self.touch = idle_press() if args.touch else None
        self.snapshot_requests = []  # read live by the probe (tooling option snapshot_requests)
        # Side keys come with the touch option where the profile seeds the key rows (bank 6).
        rows = 6 in (PROFILES[args.profile]['options'].get('gpio_input_bits') or {})
        self.key = idle_key() if args.touch and rows else None
        self.power = idle_power() if self.key is not None else None
        bank2 = (PROFILES[args.profile]['options'].get('gpio_input_bits') or {}).get(2)
        # Camera cover (hold) switch: GPIO 41 = bank 2 bit 0x4; starts at the profile's level.
        self.cover = dict(at=NEVER, level=int(bool(bank2 & 0x4))) if self.key is not None and bank2 is not None else None
        self.keys = queue.Queue()  # side-key codes, or 'power'

        root.title('IM-U590S — эмулятор')
        root.configure(bg='#202028')
        left = tk.Frame(root, bg='#202028')
        left.pack(side=tk.LEFT, padx=10, pady=10, anchor='n')
        self.screen = tk.Label(left, bg='#101014', bd=0)
        self.screen.pack()
        if self.touch is not None:
            self.screen.bind('<ButtonPress-1>', self.press)
            self.screen.bind('<ButtonRelease-1>', self.tap)
            self.screen.configure(cursor='hand2')
        self.leds = tk.Canvas(left, width=PANEL[0] * self.scale, height=26 * LED_ROWS + 8,
                              bg='#101014', highlightthickness=0)
        self.leds.pack(pady=(6, 0))
        self.led_items = self.make_leds()
        if self.touch is not None:
            self.leds.bind('<ButtonPress-1>', self.pad_press)
            self.leds.bind('<B1-Motion>', self.pad_move)
            self.leds.bind('<ButtonRelease-1>', self.pad_release)
            self.leds.configure(cursor='pencil')
        if self.preview:
            tk.Label(left, text='MDP source preview', bg='#202028', fg='#ddd').pack()
        right = tk.Frame(root, bg='#202028')
        right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10), pady=10)
        self.status = tk.Label(right, text='Загрузка прошивки и символов…', justify=tk.LEFT, anchor='nw',
                               font=('Consolas', 10), bg='#202028', fg='#e8e8e8')
        self.status.pack(fill=tk.X)
        # Controls live in the right column: under a 2x screen the left column has no room left.
        controls = tk.Frame(right, bg='#202028')
        controls.pack(fill=tk.X, pady=(6, 0))
        tk.Checkbutton(controls, text='Зеркально по X (как в документах)', variable=self.flip_x,
                       command=self.mark_dirty, bg='#202028', fg='#ddd', selectcolor='#333',
                       activebackground='#202028').pack(side=tk.LEFT)
        tk.Button(controls, text='Сохранить снимок', command=self.save_snapshot, bg='#333', fg='#eee',
                  activebackground='#444', activeforeground='#fff', bd=0, padx=8, pady=3).pack(side=tk.LEFT, padx=(8, 0))
        if self.key is not None:
            row = tk.Frame(right, bg='#202028')
            row.pack(fill=tk.X, pady=(6, 0))
            tk.Label(row, text='Клавиши:', bg='#202028', fg='#ddd').pack(side=tk.LEFT)
            for code in SIDE_KEYS:
                tk.Button(row, text=f'{code:#04x} {KEY_NAMES[code]}' if code in KEY_NAMES else f'{code:#04x}', command=lambda c=code: self.keys.put(c), bg='#333', fg='#eee',
                          activebackground='#444', activeforeground='#fff', bd=0, padx=6, pady=2).pack(side=tk.LEFT, padx=(4, 0))
            tk.Button(row, text='End/питание', command=lambda: self.keys.put('power'), bg='#533', fg='#eee',
                      activebackground='#644', activeforeground='#fff', bd=0, padx=6, pady=2).pack(side=tk.LEFT, padx=(8, 0))
            if self.cover is not None:
                tk.Button(row, text='Шторка (hold)', command=lambda: self.keys.put('cover'), bg='#335', fg='#eee',
                          activebackground='#446', activeforeground='#fff', bd=0, padx=6, pady=2).pack(side=tk.LEFT, padx=(8, 0))
        self.details = tk.Text(right, width=88, height=30, font=('Consolas', 10), bg='#15151b', fg='#e0e0e0',
                               insertbackground='#e0e0e0', wrap=tk.WORD, bd=0)
        self.details.pack(fill=tk.BOTH, expand=True, pady=(8, 0))
        self.details.insert('1.0', 'Прогон идёт. Здесь появится причина остановки и цепочка вызовов.')
        self.details.configure(state=tk.DISABLED)
        self.photo = None
        self.render()
        threading.Thread(target=self.worker, daemon=True).start()
        root.after(200, self.poll)

    def make_leds(self):
        width, step, radius = PANEL[0] * self.scale, 26, 8
        items = []
        for led in range(LED_COUNT):
            row, column = led_position(led)
            x = width / 2 + (column - 4) * step * 0.9
            y = 4 + step / 2 + row * step
            items.append(self.leds.create_oval(x - radius, y - radius, x + radius, y + radius,
                                               fill='#202028', outline='#333'))
        return items

    def show_leds(self, colours):
        """Last colours written to the dot-LED driver (passive bus-6 model)."""
        for item, rgb in zip(self.led_items, colours):
            level = [min(255, round(255 * (v / LED_FULL) ** 0.5)) if v else 0 for v in rgb]
            self.leds.itemconfigure(item, fill='#%02x%02x%02x' % tuple(max(0x20, v) if not any(level) else v
                                                                       for v in level))

    def panel_point(self, event):
        x, y = event.x // self.scale, event.y // self.scale
        if self.flip_x.get():
            x = PANEL[0] - 1 - x
        return (x, y) if 0 <= x < PANEL[0] and 0 <= y < PANEL[1] else None

    def pad_point(self, event):
        """Panel point (x, 430..579) under the LED canvas, which stands for the jewel-box pad."""
        width, height = int(self.leds['width']), int(self.leds['height'])
        x = min(max(event.x, 0), width - 1) * PANEL[0] // width
        if self.flip_x.get():
            x = PANEL[0] - 1 - x
        y = PAD_Y[0] + min(max(event.y, 0), height - 1) * (PAD_Y[1] - PAD_Y[0]) // (height - 1)
        return x, y

    def pad_press(self, event):
        self.pad_stroke = [self.pad_point(event)]

    def pad_move(self, event):
        if getattr(self, 'pad_stroke', None) is not None:
            self.pad_stroke.append(self.pad_point(event))

    def pad_release(self, event):
        """Jewel-box pad: a click is a tap, a drawn stroke goes to the guest point by point."""
        stroke, self.pad_stroke = getattr(self, 'pad_stroke', None), None
        if not stroke:
            return
        if self.calibration is None:
            self.status.configure(text='Калибровка касания ещё не прочитана из памяти гостя')
            return
        stroke.append(self.pad_point(event))
        xs, ys = [p[0] for p in stroke], [p[1] for p in stroke]
        raw = [screen_to_raw(self.calibration, *p) for p in stroke]
        if max(max(xs) - min(xs), max(ys) - min(ys)) < SWIPE_MIN_PIXELS:
            self.taps.put((raw[0], None))
            return
        step = max(1, len(raw) // GESTURE_POINTS)
        path = raw[::step] if raw[::step][-1] == raw[-1] else raw[::step] + [raw[-1]]
        self.taps.put((path[0], path[1:]))

    def press(self, event):
        self.press_point = self.panel_point(event)

    def tap(self, event):
        """Mouse release on the screen: a click queues a tap, a drag queues a swipe (experimental touch)."""
        start, end = getattr(self, 'press_point', None), self.panel_point(event)
        self.press_point = None
        if start is None:
            return
        if self.calibration is None:
            self.status.configure(text='Калибровка касания ещё не прочитана из памяти гостя')
            return
        raw = screen_to_raw(self.calibration, *start)
        if end is not None and max(abs(end[0] - start[0]), abs(end[1] - start[1])) >= SWIPE_MIN_PIXELS:
            self.taps.put((raw, screen_to_raw(self.calibration, *end)))
        else:
            self.taps.put((raw, None))

    def save_snapshot(self):
        """Ask the running probe for a snapshot; resume it later with --resume PATH."""
        folder = self.args.snapshot_dir
        folder.mkdir(parents=True, exist_ok=True)
        instructions = self.last_tick[0] if self.last_tick else 0
        path = folder / f'viewer-{instructions // 1_000_000}M-{time.strftime("%H%M%S")}.snap'
        self.snapshot_requests.append(str(path))
        self.status.configure(text=f'Снимок будет сохранён: {path}')

    def mark_dirty(self):
        self.dirty = True
        self.render()

    def worker(self):
        try:
            firmware = Firmware(self.args.firmware)
            self.symbols = SymbolTable(firmware.data)
            profile = PROFILES[self.args.profile]
            limit = self.args.instructions or profile['limit']
            if self.preview and firmware.sha256 != S0189128_SHA:
                raise ValueError('MDP source preview requires verified S0189128 firmware')
            sent = [0]

            def observer(kind, info):
                if kind == 'watch':
                    if self.preview and info['pc'] == MDP_DISP_UPDATE:
                        try:
                            frame = capture_frame(info['read'], info['args'][0])
                            self.events.put(('frame', frame))
                        except ValueError as error:
                            self.events.put(('preview_error', str(error)))
                    return
                packets = info.get('video_packets', ())
                new = list(packets[sent[0]:])
                sent[0] += len(new)
                if kind == 'tick' and self.touch is not None:
                    self.calibration = read_calibration(info['read']) or self.calibration
                    while not self.taps.empty():
                        (rx, ry), end = self.taps.get_nowait()
                        queue_tap(self.touch, info['instructions'], rx, ry,
                                  self.tap_length('gesture' if isinstance(end, list) else end is not None), end)
                        self.events.put(('tap', info['instructions'], rx, ry))
                if kind == 'tick' and self.key is not None:
                    while not self.keys.empty():
                        code = self.keys.get_nowait()
                        if code == 'power':
                            queue_power(self.power, info['instructions'], self.key_length())
                        elif code == 'cover':
                            self.cover['level'] ^= 1  # a switch: each click flips GPIO 41
                            self.cover['at'] = info['instructions'] + 1
                        else:
                            queue_key(self.key, info['instructions'], code, self.key_length())
                if kind == 'tick' and info.get('led_colours') is not None:
                    self.events.put(('leds', info['led_colours']))
                if kind == 'tick':
                    self.events.put(('tick', info['instructions'], info['pc'], info['lr'],
                                     info['video_packet_count'], new))
                else:
                    self.events.put(('stop', info['report'], info['stack_words'], new))

            self.events.put(('started', limit, len(self.symbols)))
            options = dict(profile['options'])
            if self.args.nv_dump:
                options['nv_dump'] = self.args.nv_dump
            tooling = {}
            if self.preview:
                tooling['watch_pcs'] = {MDP_DISP_UPDATE: 'mdp_disp_update'}
            if self.touch is not None:
                options['touch_press'] = self.touch
            if self.key is not None:
                options['key_press'] = self.key
                options['power_key_press'] = self.power
            if self.cover is not None:
                options['cover_switch'] = self.cover
            if self.args.fast:
                tooling['fast'] = True
            tooling['snapshot_requests'] = self.snapshot_requests
            if self.args.resume:
                tooling['resume_from'] = self.args.resume
                changes = (set(self.args.resume_option_change) | ({'touch_press'} if self.touch is not None else set())
                           | ({'key_press', 'power_key_press', 'cover_switch'} if self.key is not None else set()))
                tooling['resume_option_changes'] = tuple(sorted(changes))
            probe(firmware, limit, self.args.seconds or profile['seconds'], profile['ram_regions'], **options,
                  observer=observer, observer_every=self.args.every, **tooling)
        except Exception as error:  # surfaced in the window instead of a silent thread death
            self.events.put(('error', f'{type(error).__name__}: {error}'))

    def key_length(self):
        scale = PROFILES[self.args.profile]['options'].get('counter_scale') or 128
        return tap_instructions(KEY_MS, scale)

    def tap_length(self, swipe=False):
        """Press length in instructions: --touch-hold, else TAP_MS (swipe SWIPE_MS) of slow-counter time."""
        if self.args.touch_hold is not None and not swipe:
            return self.args.touch_hold
        scale = PROFILES[self.args.profile]['options'].get('counter_scale') or 128
        return tap_instructions(GESTURE_MS if swipe == 'gesture' else SWIPE_MS if swipe else TAP_MS, scale)

    def poll(self):
        stop = None
        try:
            while True:
                event = self.events.get_nowait()
                if event[0] == 'tick':
                    _, instructions, pc, lr, count, new = event
                    if not self.preview:
                        self.canvas_model.apply(new)
                    self.dirty = self.dirty or bool(new)
                    self.last_tick = (instructions, pc, lr, count)
                elif event[0] == 'frame':
                    self.canvas_model.apply_frame(event[1])
                    self.preview_frames += 1
                    self.dirty = True
                elif event[0] == 'preview_error':
                    if len(self.preview_errors) < 16:
                        self.preview_errors.append(event[1])
                elif event[0] == 'started':
                    self.limit = event[1]
                    self.status.configure(text=f'Символов прошивки: {event[2]}. Прогон идёт…')
                elif event[0] == 'tap':
                    self.last_tap = event[1:]
                elif event[0] == 'leds':
                    self.show_leds(event[1])
                elif event[0] == 'stop':
                    stop = event
                elif event[0] == 'error':
                    self.show_details(event[1])
                    self.status.configure(text='Ошибка запуска')
        except queue.Empty:
            pass
        if self.last_tick and not stop:
            instructions, pc, lr, count = self.last_tick
            elapsed = time.time() - self.started
            self.status.configure(text=(
                f"Инструкций: {instructions:,}".replace(',', ' ')
                + f"   ({instructions / max(elapsed, 1e-6) / 1e6:.2f} M/с, {elapsed:.0f} с)\n"
                + f"Сейчас: {self.symbols.describe(pc)}\n"
                + f"Вызвал: {self.symbols.describe(lr)}\n"
                + f"Видеопакетов: {count}"
                + (f"\nКасание: raw X={self.last_tap[1]} Y={self.last_tap[2]} в {self.last_tap[0]:,}".replace(',', ' ')
                   if self.last_tap else '')))
        if stop:
            self.finish(*stop[1:])
        else:
            self.root.after(200, self.poll)
        self.render()

    def finish(self, report, stack_words, new):
        if not self.preview:
            self.canvas_model.apply(new)
        report['viewer_display'] = dict(source='mdp-source' if self.preview else 'mddi',
                                       preview_frames=self.preview_frames, errors=self.preview_errors,
                                       panel_transfer_modeled=False if self.preview else None)
        self.dirty = True
        packets = report.get('interrupt_device', {}).get('mddi_host', {}).get('video_packet_count', 0)
        elapsed = time.time() - self.started
        self.status.configure(text=(f"Прогон завершён за {elapsed:.0f} с, видеопакетов: {packets}\n"
                                    f"Отчёт: {self.args.out}"))
        text = describe_stop(report, stack_words, self.symbols)
        if self.preview:
            text += f'\n\nMDP source preview: {self.preview_frames} frames (panel DMA not modeled).'
            if self.preview_errors:
                text += '\n' + '\n'.join(self.preview_errors)
        self.show_details(text)
        self.args.out.parent.mkdir(parents=True, exist_ok=True)
        self.args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
        if self.canvas_model.pixels:
            write_png(self.args.out.with_suffix('.screen.png'), *PANEL, self.canvas_model.rgba(self.flip_x.get()))

    def show_details(self, text):
        self.details.configure(state=tk.NORMAL)
        self.details.delete('1.0', tk.END)
        self.details.insert('1.0', text)
        self.details.configure(state=tk.DISABLED)

    def render(self):
        if not self.dirty:
            return
        self.dirty = False
        photo = tk.PhotoImage(data=self.canvas_model.ppm(self.flip_x.get()), format='PPM')
        if self.scale > 1:
            photo = photo.zoom(self.scale, self.scale)
        self.photo = photo
        self.screen.configure(image=photo)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--firmware', type=Path, default=None, help='PDL path (default: search sky-pandora-sources)')
    parser.add_argument('--profile', choices=sorted(PROFILES), default='full-boot')
    parser.add_argument('--instructions', type=int, default=None, help='Override the profile instruction budget')
    parser.add_argument('--resume', type=Path, default=None, help='Resume a trusted local probe snapshot')
    parser.add_argument('--resume-option-change', action='append', default=[],
                        help='Allow a named option to differ from the snapshot (repeatable)')
    parser.add_argument('--seconds', type=int, default=None, help='Override the profile wall-clock budget')
    parser.add_argument('--every', type=int, default=500_000, help='Window update period in guest instructions')
    parser.add_argument('--nv-dump', type=Path, default=None,
                        help='Experimental: answer NV reads from a phone dump (tools/nv_dump.py)')
    parser.add_argument('--fast', action='store_true',
                        help='Fast mode: no per-instruction hook, IRQs at block boundaries (see report assumptions)')
    parser.add_argument('--touch', action='store_true',
                        help='Experimental: a click on the screen taps the touch panel (TSC2007 + PENIRQ model)')
    parser.add_argument('--touch-hold', type=int, help=f'Tap length in guest instructions (default {TAP_MS} ms of slow-counter time)')
    parser.add_argument('--scale', type=int, choices=(1, 2, 3), default=2)
    parser.add_argument('--snapshot-dir', type=Path, default=Path('analysis/snapshots'),
                        help='Where the «Сохранить снимок» button writes snapshots (local; may hold device data)')
    parser.add_argument('--out', type=Path, default=Path('analysis/viewer-last.json'),
                        help='Report written at the end; the screen goes to <out>.screen.png')
    args = parser.parse_args()
    if args.firmware is None:
        args.firmware = next(Path('sky-pandora-sources').rglob('IM-U590S_S0189128.pdl'))
    root = tk.Tk()
    Viewer(root, args)
    root.mainloop()


if __name__ == '__main__':
    main()
